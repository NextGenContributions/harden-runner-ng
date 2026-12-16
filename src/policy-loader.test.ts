import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { loadPolicySource, PolicyLoadError } from "./policy-loader";

function tmpWorkspace(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "hrng-test-"));
}

function fakeResponse(
  status: number,
  body: unknown
): Response {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => text,
    json: async () => (typeof body === "string" ? JSON.parse(body) : body),
  } as unknown as Response;
}

describe("loadPolicySource", () => {
  it("prefers the policy file on disk when it exists", async () => {
    const workspace = tmpWorkspace();
    fs.mkdirSync(path.join(workspace, ".github"));
    fs.writeFileSync(
      path.join(workspace, ".github/egress-firewall.yaml"),
      "mode: enforce\n"
    );
    const fetchImpl = jest.fn();
    const loaded = await loadPolicySource({
      policyFile: ".github/egress-firewall.yaml",
      workspace,
      repository: "my-org/my-repo",
      sha: "abc123",
      token: "t",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(loaded.source).toBe("disk");
    expect(loaded.content).toBe("mode: enforce\n");
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("fetches with the Contents API when the file is not on disk", async () => {
    const workspace = tmpWorkspace();
    const fetchImpl = jest.fn().mockResolvedValue(
      fakeResponse(200, {
        type: "file",
        encoding: "base64",
        content: Buffer.from("mode: audit\nallow:\n  - api.github.com\n").toString(
          "base64"
        ),
      })
    );
    const loaded = await loadPolicySource({
      policyFile: ".github/egress-firewall.yaml",
      workspace,
      repository: "my-org/my-repo",
      sha: "abc123",
      token: "secret-token",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(loaded.source).toBe("api");
    expect(loaded.content).toBe("mode: audit\nallow:\n  - api.github.com\n");
    expect(loaded.location).toBe(
      "github://my-org/my-repo/.github/egress-firewall.yaml@abc123"
    );
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe(
      "https://api.github.com/repos/my-org/my-repo/contents/.github/egress-firewall.yaml?ref=abc123"
    );
    expect(init.headers.Authorization).toBe("Bearer secret-token");
  });

  it("fails closed with an actionable 404 message", async () => {
    const workspace = tmpWorkspace();
    const fetchImpl = jest
      .fn()
      .mockResolvedValue(fakeResponse(404, { message: "Not Found" }));
    await expect(
      loadPolicySource({
        policyFile: ".github/egress-firewall.yaml",
        workspace,
        repository: "my-org/my-repo",
        sha: "abc123",
        token: "",
        fetchImpl: fetchImpl as unknown as typeof fetch,
      })
    ).rejects.toThrow(/contents: read/);
  });

  it("reports non-404 API errors", async () => {
    const workspace = tmpWorkspace();
    const fetchImpl = jest
      .fn()
      .mockResolvedValue(fakeResponse(403, "rate limited"));
    await expect(
      loadPolicySource({
        policyFile: ".github/egress-firewall.yaml",
        workspace,
        repository: "my-org/my-repo",
        sha: "abc123",
        token: "t",
        fetchImpl: fetchImpl as unknown as typeof fetch,
      })
    ).rejects.toThrow(/HTTP 403/);
  });

  it("errors when GITHUB_REPOSITORY is missing", async () => {
    const workspace = tmpWorkspace();
    await expect(
      loadPolicySource({
        policyFile: ".github/egress-firewall.yaml",
        workspace,
        repository: "",
        sha: "abc",
        token: "t",
      })
    ).rejects.toThrow(PolicyLoadError);
  });

  it("errors when GITHUB_SHA is missing", async () => {
    const workspace = tmpWorkspace();
    await expect(
      loadPolicySource({
        policyFile: ".github/egress-firewall.yaml",
        workspace,
        repository: "o/r",
        sha: "",
        token: "t",
      })
    ).rejects.toThrow(/GITHUB_SHA/);
  });

  it("rejects a directory response", async () => {
    const workspace = tmpWorkspace();
    const fetchImpl = jest
      .fn()
      .mockResolvedValue(fakeResponse(200, { type: "dir", content: "" }));
    await expect(
      loadPolicySource({
        policyFile: ".github/egress-firewall.yaml",
        workspace,
        repository: "o/r",
        sha: "abc",
        token: "t",
        fetchImpl: fetchImpl as unknown as typeof fetch,
      })
    ).rejects.toThrow(/not a file/);
  });
});
