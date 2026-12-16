import * as yaml from "js-yaml";
import {
  compilePolicy,
  describeCompiledPolicy,
  parseAllowEntry,
  parsePolicy,
  PolicyValidationError,
} from "./policy-compiler";
import { CompileOptions } from "./interfaces";

const options: CompileOptions = {
  upstreamResolver: "8.8.8.8:53",
  caCertPath: "/etc/iron-proxy/ca/ca.crt",
  caKeyPath: "/etc/iron-proxy/ca/ca.key",
};

describe("parsePolicy", () => {
  it("parses a full GitHub-native policy", () => {
    const policy = parsePolicy(`
mode: enforce
no-default-urls: true
allow:
  - api.github.com
  - "https://github.com/my-org/*"
  - "GET https://codeload.github.com/actions/*"
  - "100.64.0.0/10"
x-proxy:
  tls-mode: mitm
  passthrough-hosts:
    - "100.64.0.0/10"
    - controlplane.tailscale.com
`);
    expect(policy.mode).toBe("enforce");
    expect(policy["no-default-urls"]).toBe(true);
    expect(policy.allow).toHaveLength(4);
    expect(policy["x-proxy"]?.["tls-mode"]).toBe("mitm");
    expect(policy["x-proxy"]?.["passthrough-hosts"]).toEqual([
      "100.64.0.0/10",
      "controlplane.tailscale.com",
    ]);
  });

  it("rejects a missing mode", () => {
    expect(() => parsePolicy("allow:\n  - github.com\n")).toThrow(
      PolicyValidationError
    );
  });

  it("rejects an invalid mode", () => {
    expect(() => parsePolicy("mode: block\n")).toThrow(/mode.*must be one of/);
  });

  it("rejects unknown root fields", () => {
    expect(() => parsePolicy("mode: enforce\nallowed-endpoints: [x]\n")).toThrow(
      /Unsupported policy field/
    );
  });

  it("rejects unknown x-proxy fields", () => {
    expect(() =>
      parsePolicy("mode: enforce\nx-proxy:\n  proxy: yes\n")
    ).toThrow(/Unsupported x-proxy field/);
  });

  it("rejects an invalid tls-mode", () => {
    expect(() =>
      parsePolicy("mode: enforce\nx-proxy:\n  tls-mode: passthrough\n")
    ).toThrow(/tls-mode/);
  });

  it("rejects non-boolean no-default-urls", () => {
    expect(() =>
      parsePolicy("mode: enforce\nno-default-urls: 'yes'\n")
    ).toThrow(/must be a boolean/);
  });

  it("rejects non-string allow entries", () => {
    expect(() => parsePolicy("mode: enforce\nallow:\n  - 123\n")).toThrow(
      /non-empty string/
    );
  });

  it("rejects invalid YAML", () => {
    expect(() => parsePolicy("mode: [unclosed\n")).toThrow(/not valid YAML/);
  });
});

describe("parseAllowEntry", () => {
  it("classifies hostnames and wildcards", () => {
    expect(parseAllowEntry("registry.npmjs.org", "allow[0]")).toEqual({
      kind: "domain",
      domain: "registry.npmjs.org",
    });
    expect(parseAllowEntry("*.example.com", "allow[0]")).toEqual({
      kind: "domain",
      domain: "*.example.com",
    });
  });

  it("normalizes GitHub-style single-star suffix patterns", () => {
    const parsed = parseAllowEntry("*actions.githubusercontent.com", "allow[0]");
    expect(parsed.domain).toBe("*.actions.githubusercontent.com");
    expect(parsed.warning).toContain("normalized");
  });

  it("classifies CIDRs (IPv4 and IPv6)", () => {
    expect(parseAllowEntry("100.64.0.0/10", "allow[0]")).toEqual({
      kind: "cidr",
      cidr: "100.64.0.0/10",
    });
    expect(parseAllowEntry("fd7a:115c:a1e0::/48", "allow[0]")).toEqual({
      kind: "cidr",
      cidr: "fd7a:115c:a1e0::/48",
    });
  });

  it("classifies a URL with a path as a rule with all methods", () => {
    const parsed = parseAllowEntry("https://github.com/my-org/*", "allow[0]");
    expect(parsed.kind).toBe("rule");
    expect(parsed.rule?.host).toBe("github.com");
    expect(parsed.rule?.paths).toEqual(["/my-org/*"]);
    expect(parsed.rule?.methods).toEqual([
      "GET",
      "POST",
      "PUT",
      "PATCH",
      "DELETE",
      "HEAD",
      "OPTIONS",
    ]);
  });

  it("classifies METHOD URL as a rule restricted to that method", () => {
    const parsed = parseAllowEntry(
      "GET https://codeload.github.com/actions/*",
      "allow[0]"
    );
    expect(parsed.rule).toEqual({
      host: "codeload.github.com",
      methods: ["GET"],
      paths: ["/actions/*"],
    });
  });

  it("treats a bare URL as a host allow", () => {
    expect(parseAllowEntry("https://api.github.com/", "allow[0]")).toEqual({
      kind: "domain",
      domain: "api.github.com",
    });
  });

  it("rejects malformed entries", () => {
    expect(() => parseAllowEntry("not a valid entry", "allow[0]")).toThrow(
      PolicyValidationError
    );
    expect(() => parseAllowEntry("ftp://example.com/x", "allow[1]")).toThrow(
      /not a valid allow entry/
    );
    expect(() => parseAllowEntry("https://", "allow[2]")).toThrow(
      /not a valid allow entry/
    );
  });
});

describe("compilePolicy", () => {
  it("enforce mode prepends the default GitHub hosts", () => {
    const compiled = compilePolicy(
      parsePolicy("mode: enforce\nallow:\n  - registry.npmjs.org\n"),
      options
    );
    expect(compiled.mode).toBe("enforce");
    expect(compiled.warn).toBe(false);
    expect(compiled.domains).toEqual([
      "api.github.com",
      "*.actions.githubusercontent.com",
      "*.githubusercontent.com",
      "*.blob.core.windows.net",
      "*.pkg.github.com",
      "*.githubapp.com",
      "github.com",
      "*.github.com",
      "codeload.github.com",
      "registry.npmjs.org",
    ]);
    expect(compiled.config.transforms[0].config.warn).toBe(false);
  });

  it("no-default-urls omits the default hosts but keeps runner infrastructure", () => {
    const compiled = compilePolicy(
      parsePolicy(
        "mode: enforce\nno-default-urls: true\nallow:\n  - registry.npmjs.org\n"
      ),
      options
    );
    expect(compiled.domains).toEqual([
      "api.github.com",
      "*.actions.githubusercontent.com",
      "*.githubusercontent.com",
      "*.blob.core.windows.net",
      "*.pkg.github.com",
      "*.githubapp.com",
      "registry.npmjs.org",
    ]);
    expect(compiled.domains).not.toContain("github.com");
  });

  it("audit mode sets warn: true", () => {
    const compiled = compilePolicy(
      parsePolicy("mode: audit\nallow:\n  - api.github.com\n"),
      options
    );
    expect(compiled.warn).toBe(true);
    expect(compiled.config.transforms[0].config.warn).toBe(true);
  });

  it("log mode allows everything and emits a warning", () => {
    const compiled = compilePolicy(
      parsePolicy("mode: log\nallow:\n  - api.github.com\n"),
      options
    );
    expect(compiled.warn).toBe(false);
    expect(compiled.domains).toEqual(["*"]);
    expect(compiled.rules).toEqual([]);
    expect(compiled.warnings.join(" ")).toContain("mode 'log'");
  });

  it("emits iron-proxy rules with host (not domain) and method/path fields", () => {
    const compiled = compilePolicy(
      parsePolicy(
        "mode: enforce\nno-default-urls: true\nallow:\n" +
          '  - "https://github.com/my-org/*"\n' +
          '  - "GET https://api.github.com/repos/my-org/*"\n'
      ),
      options
    );
    expect(compiled.rules).toEqual([
      {
        host: "github.com",
        methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        paths: ["/my-org/*"],
      },
      {
        host: "api.github.com",
        methods: ["GET"],
        paths: ["/repos/my-org/*"],
      },
    ]);
    const parsedYaml = yaml.load(compiled.yaml) as any;
    const allowlist = parsedYaml.transforms[0].config;
    expect(allowlist.rules[0].host).toBe("github.com");
    expect(allowlist.rules[0].domain).toBeUndefined();
  });

  it("deduplicates repeated entries", () => {
    const compiled = compilePolicy(
      parsePolicy(
        "mode: enforce\nno-default-urls: true\nallow:\n  - github.com\n  - github.com\n"
      ),
      options
    );
    expect(compiled.domains).toEqual([
      "api.github.com",
      "*.actions.githubusercontent.com",
      "*.githubusercontent.com",
      "*.blob.core.windows.net",
      "*.pkg.github.com",
      "*.githubapp.com",
      "github.com",
    ]);
  });

  it("writes a valid mitm tls block with CA paths", () => {
    const compiled = compilePolicy(parsePolicy("mode: enforce\n"), options);
    const parsedYaml = yaml.load(compiled.yaml) as any;
    expect(parsedYaml.tls).toEqual({
      mode: "mitm",
      ca_cert: "/etc/iron-proxy/ca/ca.crt",
      ca_key: "/etc/iron-proxy/ca/ca.key",
    });
    expect(parsedYaml.dns.proxy_ip).toBe("127.0.0.1");
    expect(parsedYaml.dns.upstream_resolver).toBe("8.8.8.8:53");
    expect(parsedYaml.proxy.http_listen).toBe(":80");
    expect(parsedYaml.proxy.https_listen).toBe(":443");
  });

  it("writes an sni-only tls block without CA fields", () => {
    const compiled = compilePolicy(
      parsePolicy("mode: enforce\nx-proxy:\n  tls-mode: sni-only\n"),
      options
    );
    const parsedYaml = yaml.load(compiled.yaml) as any;
    expect(parsedYaml.tls).toEqual({ mode: "sni-only" });
  });

  it("downgrades L7 rules to host rules in sni-only mode", () => {
    const compiled = compilePolicy(
      parsePolicy(
        "mode: enforce\nno-default-urls: true\n" +
          "x-proxy:\n  tls-mode: sni-only\n" +
          'allow:\n  - "https://github.com/my-org/*"\n'
      ),
      options
    );
    expect(compiled.rules).toEqual([]);
    expect(compiled.domains).toContain("github.com");
    expect(compiled.warnings.join(" ")).toContain("downgraded");
  });

  it("splits passthrough-hosts into DNS passthrough and CIDR exemptions", () => {
    const compiled = compilePolicy(
      parsePolicy(
        "mode: enforce\n" +
          "x-proxy:\n  passthrough-hosts:\n" +
          '    - "100.64.0.0/10"\n' +
          "    - controlplane.tailscale.com\n"
      ),
      options
    );
    expect(compiled.passthroughHosts).toEqual(["controlplane.tailscale.com"]);
    expect(compiled.passthroughCidrs).toEqual(["100.64.0.0/10"]);
    const parsedYaml = yaml.load(compiled.yaml) as any;
    expect(parsedYaml.dns.passthrough).toEqual(["controlplane.tailscale.com"]);
  });

  it("omits dns.passthrough when there are no passthrough hostnames", () => {
    const compiled = compilePolicy(parsePolicy("mode: enforce\n"), options);
    const parsedYaml = yaml.load(compiled.yaml) as any;
    expect(parsedYaml.dns.passthrough).toBeUndefined();
  });

  it("describes the compiled policy", () => {
    const compiled = compilePolicy(
      parsePolicy("mode: audit\nno-default-urls: true\nallow:\n  - api.github.com\n"),
      options
    );
    expect(describeCompiledPolicy(compiled)).toBe(
      "mode=audit tls-mode=mitm warn=true domains=6 rules=0 cidrs=0"
    );
  });
});
