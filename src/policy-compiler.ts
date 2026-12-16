/**
 * Validates the GitHub-native `.github/egress-firewall.yaml` schema and
 * compiles it into an iron-proxy configuration.
 *
 * Modification notice (Apache-2.0): new file in the harden-runner-ng fork.
 *
 * Schema notes (verified against iron-proxy's internal/config/config.go and
 * internal/hostmatch):
 *  - allowlist `rules` entries use `host` (or `cidr`), not `domain`.
 *  - `*.example.com` matches any subdomain depth and `example.com` itself;
 *    `*` matches any host.
 *  - path patterns ending in `/*` match that prefix; others use Go path globs.
 */

import * as net from "net";
import * as yaml from "js-yaml";
import {
  ALL_HTTP_METHODS,
  DEFAULT_ALLOWED_HOSTS,
  REQUIRED_RUNNER_HOSTS,
} from "./constants";
import {
  CompileOptions,
  CompiledPolicy,
  EgressFirewallPolicy,
  EgressMode,
  IronProxyAllowlistConfig,
  IronProxyConfig,
  IronProxyRule,
  TlsMode,
} from "./interfaces";

export class PolicyValidationError extends Error {}

const ROOT_KEYS = new Set(["mode", "no-default-urls", "allow", "x-proxy"]);
const XPROXY_KEYS = new Set(["tls-mode", "passthrough-hosts"]);
const MODES: EgressMode[] = ["log", "audit", "enforce"];
const METHODS = ALL_HTTP_METHODS.join("|");
const METHOD_URL_RE = new RegExp(
  `^(${METHODS})\\s+(https?)://([^/\\s?#]+)(/\\S*)?$`,
  "i"
);
const URL_RE = /^(https?):\/\/([^/\s?#]+)(\/\S*)?$/i;
const HOST_RE = /^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

export function isCidr(value: string): boolean {
  const parts = value.split("/");
  if (parts.length !== 2) return false;
  const version = net.isIP(parts[0]);
  if (version === 0) return false;
  if (!/^\d{1,3}$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  return version === 4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}

function normalizeHostPattern(value: string, where: string): string {
  let pattern = value.trim().toLowerCase();
  if (pattern === "*") {
    return pattern;
  }
  // GitHub's native schema writes suffix patterns as `*foo.example.com`;
  // iron-proxy only supports the `*.` form.
  if (pattern.startsWith("*") && !pattern.startsWith("*.")) {
    pattern = `*.${pattern.slice(1)}`;
  }
  if (!HOST_RE.test(pattern)) {
    throw new PolicyValidationError(
      `${where}: '${value}' is not a valid hostname, hostname wildcard, CIDR, or URL.`
    );
  }
  return pattern;
}

function ensureStringArray(value: unknown, where: string): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    throw new PolicyValidationError(`${where} must be a list of strings.`);
  }
  return value.map((item, index) => {
    if (typeof item !== "string" || item.trim() === "") {
      throw new PolicyValidationError(
        `${where}[${index}] must be a non-empty string.`
      );
    }
    return item.trim();
  });
}

export function parsePolicy(yamlText: string): EgressFirewallPolicy {
  let parsed: unknown;
  try {
    parsed = yaml.load(yamlText);
  } catch (err) {
    throw new PolicyValidationError(
      `Policy file is not valid YAML: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (!isPlainObject(parsed)) {
    throw new PolicyValidationError(
      "Policy file must be a YAML mapping with at least a 'mode' field."
    );
  }

  const unknownRoot = Object.keys(parsed).filter((key) => !ROOT_KEYS.has(key));
  if (unknownRoot.length > 0) {
    throw new PolicyValidationError(
      `Unsupported policy field(s): ${unknownRoot.join(", ")}. ` +
        `Supported fields are: ${[...ROOT_KEYS].join(", ")}.`
    );
  }

  const mode = parsed.mode;
  if (typeof mode !== "string" || !MODES.includes(mode as EgressMode)) {
    throw new PolicyValidationError(
      `Policy field 'mode' must be one of ${MODES.join(", ")}; got ${JSON.stringify(mode)}.`
    );
  }

  const noDefault = parsed["no-default-urls"];
  if (noDefault !== undefined && typeof noDefault !== "boolean") {
    throw new PolicyValidationError(
      "Policy field 'no-default-urls' must be a boolean (true or false)."
    );
  }

  const allow = ensureStringArray(parsed.allow, "Policy field 'allow'");

  let xProxy: EgressFirewallPolicy["x-proxy"];
  if (parsed["x-proxy"] !== undefined && parsed["x-proxy"] !== null) {
    if (!isPlainObject(parsed["x-proxy"])) {
      throw new PolicyValidationError("Policy field 'x-proxy' must be a mapping.");
    }
    const xp = parsed["x-proxy"];
    const unknownX = Object.keys(xp).filter((key) => !XPROXY_KEYS.has(key));
    if (unknownX.length > 0) {
      throw new PolicyValidationError(
        `Unsupported x-proxy field(s): ${unknownX.join(", ")}. ` +
          `Supported fields are: ${[...XPROXY_KEYS].join(", ")}.`
      );
    }
    const tlsMode = xp["tls-mode"];
    if (
      tlsMode !== undefined &&
      tlsMode !== "mitm" &&
      tlsMode !== "sni-only"
    ) {
      throw new PolicyValidationError(
        `x-proxy.tls-mode must be 'mitm' or 'sni-only'; got ${JSON.stringify(tlsMode)}.`
      );
    }
    xProxy = {
      "tls-mode": tlsMode as TlsMode | undefined,
      "passthrough-hosts": ensureStringArray(
        xp["passthrough-hosts"],
        "Policy field 'x-proxy.passthrough-hosts'"
      ),
    };
  }

  return {
    mode: mode as EgressMode,
    "no-default-urls": noDefault as boolean | undefined,
    allow,
    "x-proxy": xProxy,
  };
}

interface ParsedAllowEntry {
  kind: "domain" | "cidr" | "rule";
  domain?: string;
  cidr?: string;
  rule?: IronProxyRule;
  warning?: string;
}

export function parseAllowEntry(entry: string, where: string): ParsedAllowEntry {
  const value = entry.trim();

  if (isCidr(value)) {
    return { kind: "cidr", cidr: value };
  }

  const methodMatch = METHOD_URL_RE.exec(value);
  if (methodMatch) {
    const method = methodMatch[1].toUpperCase();
    const host = normalizeHostPattern(methodMatch[3], where);
    const path = methodMatch[4] || "/";
    if (path === "/") {
      return { kind: "domain", domain: host };
    }
    return {
      kind: "rule",
      rule: { host, methods: [method], paths: [path] },
    };
  }

  const urlMatch = URL_RE.exec(value);
  if (urlMatch) {
    const host = normalizeHostPattern(urlMatch[2], where);
    const path = urlMatch[3] || "/";
    if (path === "/") {
      return { kind: "domain", domain: host };
    }
    return {
      kind: "rule",
      rule: {
        host,
        methods: [...ALL_HTTP_METHODS],
        paths: [path],
      },
    };
  }

  if (/:\/\//.test(value) || /\s/.test(value)) {
    throw new PolicyValidationError(
      `${where}: '${entry}' is not a valid allow entry. Expected a hostname, ` +
        "hostname wildcard, CIDR, URL (https://host/path), or 'METHOD https://host/path'."
    );
  }

  const original = value;
  const domain = normalizeHostPattern(value, where);
  if (domain !== original.toLowerCase()) {
    return {
      kind: "domain",
      domain,
      warning: `${where}: normalized '${original}' to '${domain}' for iron-proxy host matching.`,
    };
  }
  return { kind: "domain", domain };
}

export function compilePolicy(
  policy: EgressFirewallPolicy,
  options: CompileOptions
): CompiledPolicy {
  const warnings: string[] = [];
  const tlsMode: TlsMode = policy["x-proxy"]?.["tls-mode"] ?? "mitm";
  const warn = policy.mode === "audit";

  let domains: string[] = [];
  const cidrs: string[] = [];
  const rules: IronProxyRule[] = [];

  if (policy.mode === "log") {
    domains = ["*"];
    warnings.push(
      "mode 'log' records all outbound traffic and blocks nothing; the allow list is not enforced."
    );
  } else {
    domains.push(...REQUIRED_RUNNER_HOSTS);
    if (!policy["no-default-urls"]) {
      domains.push(...DEFAULT_ALLOWED_HOSTS);
    }
    (policy.allow ?? []).forEach((entry, index) => {
      const parsed = parseAllowEntry(entry, `allow[${index}]`);
      if (parsed.warning) warnings.push(parsed.warning);
      if (parsed.kind === "domain" && parsed.domain) domains.push(parsed.domain);
      if (parsed.kind === "cidr" && parsed.cidr) cidrs.push(parsed.cidr);
      if (parsed.kind === "rule" && parsed.rule) rules.push(parsed.rule);
    });
  }

  const passthroughHosts: string[] = [];
  const passthroughCidrs: string[] = [];
  (policy["x-proxy"]?.["passthrough-hosts"] ?? []).forEach((entry, index) => {
    const value = entry.trim();
    const where = `x-proxy.passthrough-hosts[${index}]`;
    if (isCidr(value)) {
      passthroughCidrs.push(value);
    } else {
      passthroughHosts.push(normalizeHostPattern(value, where));
    }
  });

  // sni-only mode cannot see method or path: downgrade rules to host rules.
  let effectiveRules = rules;
  if (tlsMode === "sni-only" && rules.length > 0) {
    for (const rule of rules) {
      if (rule.host) domains.push(rule.host);
      else if (rule.cidr) cidrs.push(rule.cidr);
    }
    effectiveRules = [];
    warnings.push(
      "x-proxy.tls-mode is 'sni-only', which only inspects the TLS SNI hostname; " +
        "URL-path and HTTP-method rules were downgraded to host-level allow rules."
    );
  }

  domains = dedupe(domains);
  const dedupedCidrs = dedupe(cidrs);
  const dedupedRules = dedupeRules(effectiveRules);

  const allowlist: IronProxyAllowlistConfig = {
    warn,
    domains,
    cidrs: dedupedCidrs,
    rules: dedupedRules,
  };

  const config: IronProxyConfig = {
    dns: {
      listen: options.dnsListen ?? ":53",
      proxy_ip: "127.0.0.1",
      upstream_resolver: options.upstreamResolver,
      ...(passthroughHosts.length > 0 ? { passthrough: passthroughHosts } : {}),
    },
    proxy: {
      http_listen: options.httpListen ?? ":80",
      https_listen: options.httpsListen ?? ":443",
    },
    tls:
      tlsMode === "mitm"
        ? {
            mode: "mitm",
            ca_cert: options.caCertPath,
            ca_key: options.caKeyPath,
          }
        : { mode: "sni-only" },
    transforms: [{ name: "allowlist", config: allowlist }],
    log: { level: "info" },
  };

  const yamlBody = yaml.dump(config, {
    noRefs: true,
    lineWidth: -1,
    noCompatMode: true,
  });
  const header =
    "# Generated by harden-runner-ng from .github/egress-firewall.yaml\n" +
    `# mode: ${policy.mode} | tls-mode: ${tlsMode} | warn: ${warn}\n`;
  const yamlText = header + yamlBody;

  return {
    mode: policy.mode,
    tlsMode,
    warn,
    domains,
    cidrs: dedupedCidrs,
    rules: dedupedRules,
    passthroughHosts,
    passthroughCidrs,
    warnings,
    config,
    yaml: yamlText,
  };
}

function dedupe(values: string[]): string[] {
  return Array.from(new Set(values));
}

function dedupeRules(rules: IronProxyRule[]): IronProxyRule[] {
  const seen = new Set<string>();
  const result: IronProxyRule[] = [];
  for (const rule of rules) {
    const key = JSON.stringify(rule);
    if (!seen.has(key)) {
      seen.add(key);
      result.push(rule);
    }
  }
  return result;
}

export function describeCompiledPolicy(compiled: CompiledPolicy): string {
  const allowlist = compiled.config.transforms[0].config;
  return (
    `mode=${compiled.mode} tls-mode=${compiled.tlsMode} warn=${allowlist.warn} ` +
    `domains=${allowlist.domains.length} rules=${allowlist.rules.length} ` +
    `cidrs=${allowlist.cidrs.length}`
  );
}
