import {
  countEntries,
  parseLogLines,
  renderMarkdownSummary,
  summarizeDetails,
  summarizeHosts,
  truncatePath,
} from "./summary";

const logLines = [
  JSON.stringify({
    level: "INFO",
    msg: "request",
    audit: {
      host: "api.github.com",
      method: "GET",
      path: "/repos/my-org/my-repo",
      action: "allow",
      status_code: 200,
    },
    request_transforms: [{ name: "allowlist", action: "continue" }],
  }),
  JSON.stringify({
    level: "INFO",
    msg: "request",
    audit: {
      host: "github.com",
      method: "GET",
      path: "/my-org/repo.git/info/refs?service=git-upload-pack",
      action: "allow",
      status_code: 200,
    },
    request_transforms: [
      { name: "allowlist", action: "continue", annotations: { action: "warn" } },
    ],
  }),
  JSON.stringify({
    level: "WARN",
    msg: "request",
    audit: {
      host: "gist.github.com",
      method: "GET",
      path: "/octocat",
      action: "reject",
      status_code: 403,
    },
    request_transforms: [{ name: "allowlist", action: "reject" }],
    rejected_by: "allowlist",
  }),
  "not json at all",
  "",
].join("\n");

describe("parseLogLines", () => {
  it("classifies allow, WOULDBLOCK and blocked entries", () => {
    const entries = parseLogLines(logLines);
    expect(entries).toHaveLength(3);
    expect(entries[0]).toMatchObject({
      host: "api.github.com",
      method: "GET",
      path: "/repos/my-org/my-repo",
      action: "allow",
      statusCode: 200,
    });
    expect(entries[1]).toMatchObject({
      host: "github.com",
      action: "would_block",
      path: "/my-org/repo.git/info/refs",
    });
    expect(entries[2]).toMatchObject({
      host: "gist.github.com",
      action: "blocked",
    });
  });

  it("reads warn annotations from tunnel transforms", () => {
    const entries = parseLogLines(
      JSON.stringify({
        audit: { host: "example.com", method: "CONNECT", path: "/", action: "allow" },
        tunnel: {
          request_transforms: [
            { name: "allowlist", annotations: { action: "warn" } },
          ],
        },
      })
    );
    expect(entries).toHaveLength(1);
    expect(entries[0].action).toBe("would_block");
  });

  it("maps other audit actions to error", () => {
    const entries = parseLogLines(
      JSON.stringify({
        audit: { host: "x.test", method: "GET", path: "/", action: "error" },
      })
    );
    expect(entries[0].action).toBe("error");
  });

  it("returns an empty list for empty input", () => {
    expect(parseLogLines("")).toEqual([]);
  });
});

describe("summarizeHosts", () => {
  it("rolls up per host sorted by total", () => {
    const entries = parseLogLines(logLines);
    entries.push({ ...entries[0] });
    const hosts = summarizeHosts(entries);
    expect(hosts[0]).toMatchObject({
      host: "api.github.com",
      total: 2,
      allowed: 2,
      wouldBlock: 0,
      blocked: 0,
    });
    expect(hosts.map((h) => h.host)).toEqual([
      "api.github.com",
      "gist.github.com",
      "github.com",
    ]);
  });
});

describe("summarizeDetails", () => {
  it("aggregates identical host/method/path/action rows", () => {
    const entries = parseLogLines(logLines);
    entries.push({ ...entries[0] });
    const details = summarizeDetails(entries);
    expect(details[0]).toEqual({
      host: "api.github.com",
      method: "GET",
      path: "/repos/my-org/my-repo",
      action: "allow",
      count: 2,
    });
  });
});

describe("renderMarkdownSummary", () => {
  it("renders host and detail tables with WOULDBLOCK labels", () => {
    const md = renderMarkdownSummary({
      mode: "audit",
      entries: parseLogLines(logLines),
      showFullPaths: true,
    });
    expect(md).toContain("## Harden-Runner NG egress summary");
    expect(md).toContain("Policy mode: **audit**");
    expect(md).toContain("| Host | Requests | Allowed | WOULDBLOCK | Blocked |");
    expect(md).toContain("| github.com | 1 | 0 | 1 | 0 |");
    expect(md).toContain("| gist.github.com | 1 | 0 | 0 | 1 |");
    expect(md).toContain("WOULDBLOCK");
    expect(md).toContain("BLOCKED");
    expect(md).toContain("/octocat");
  });

  it("reports when no traffic was recorded", () => {
    const md = renderMarkdownSummary({
      mode: "enforce",
      entries: [],
      showFullPaths: true,
    });
    expect(md).toContain("No iron-proxy traffic recorded.");
  });

  it("truncates paths when show-full-paths is false", () => {
    const longPath = "/" + "a".repeat(120);
    const md = renderMarkdownSummary({
      mode: "enforce",
      entries: [
        { host: "example.com", method: "GET", path: longPath, action: "allow" },
      ],
      showFullPaths: false,
    });
    expect(md).not.toContain(longPath);
    expect(md).toContain("…");
  });

  it("limits detail rows and says how many were omitted", () => {
    const entries = Array.from({ length: 5 }, (_, i) => ({
      host: "example.com",
      method: "GET",
      path: `/p${i}`,
      action: "allow" as const,
    }));
    const md = renderMarkdownSummary({
      mode: "enforce",
      entries,
      showFullPaths: true,
      maxDetailRows: 2,
    });
    expect(md).toContain("3 more distinct request(s) omitted");
  });

  it("escapes pipes in host and path", () => {
    const md = renderMarkdownSummary({
      mode: "enforce",
      entries: [
        {
          host: "evil|host",
          method: "GET",
          path: "/a|b",
          action: "allow",
        },
      ],
      showFullPaths: true,
    });
    expect(md).toContain("evil\\|host");
    expect(md).toContain("/a\\|b");
  });
});

describe("countEntries", () => {
  it("counts each action type", () => {
    expect(countEntries(parseLogLines(logLines))).toEqual({
      total: 3,
      allowed: 1,
      wouldBlock: 1,
      blocked: 1,
      errors: 0,
    });
  });
});

describe("truncatePath", () => {
  it("keeps the tail of long paths", () => {
    expect(truncatePath("/" + "a".repeat(100), 20)).toBe("…" + "a".repeat(19));
  });
});
