/**
 * Pre-step: load the egress policy, install and start iron-proxy, lock down
 * DNS/iptables and revoke sudo/Docker access before any untrusted step runs.
 *
 * Modification notice (Apache-2.0): rewritten in the harden-runner-ng fork
 * from step-security/harden-runner's setup.ts (3-phase pre/main/post
 * lifecycle retained; all StepSecurity SaaS/telemetry code removed).
 */

import * as core from "@actions/core";
import * as os from "os";
import {
  ACTION_NAME,
  DEFAULT_IRON_PROXY_VERSION,
  DEFAULT_POLICY_FILE,
  DEFAULT_UPSTREAM_RESOLVER,
  IRON_PROXY_CA_CERT,
  IRON_PROXY_CA_KEY,
  IRON_PROXY_LOG_FILE,
  LOG_PREFIX,
} from "./constants";
import { applyFirewall, configureDns, restoreDns } from "./firewall-setup";
import {
  compilePolicy,
  describeCompiledPolicy,
  parsePolicy,
} from "./policy-compiler";
import { loadPolicySource } from "./policy-loader";
import {
  caEnvironment,
  generateCa,
  installIronProxy,
  installSystemCa,
  startProxy,
  writeProxyConfig,
} from "./proxy-setup";
import { run } from "./shell";

function log(message: string): void {
  core.info(`${LOG_PREFIX} ${message}`);
}

export interface SetupResult {
  mode: string;
  tlsMode: string;
  logFile: string;
  showFullPaths: boolean;
  proxyStarted: boolean;
  policyLocation: string;
  policySummary: string;
  username: string;
  disableDocker: boolean;
  disableSudo: boolean;
}

export async function runSetup(): Promise<SetupResult> {
  log(`${ACTION_NAME} pre-step starting`);

  if (process.platform !== "linux") {
    throw new Error(
      `${ACTION_NAME} only supports Linux runners (ubuntu-24.04 / ubuntu-latest); detected '${process.platform}'.`
    );
  }
  if (process.arch !== "x64" && process.arch !== "arm64") {
    throw new Error(
      `${ACTION_NAME} supports x64 and arm64 runners; detected '${process.arch}'.`
    );
  }

  const policyFile = core.getInput("policy-file") || DEFAULT_POLICY_FILE;
  const token = core.getInput("token");
  const version =
    core.getInput("iron-proxy-version") || DEFAULT_IRON_PROXY_VERSION;
  const disableSudoInput = core.getBooleanInput("disable-sudo");
  const disableDockerInput = core.getBooleanInput("disable-docker");
  const showFullPaths = core.getBooleanInput("show-full-paths");
  const upstreamResolver =
    core.getInput("upstream-resolver") || DEFAULT_UPSTREAM_RESOLVER;

  // 1. Load and validate the policy before touching the network.
  core.startGroup("Load egress firewall policy");
  const loaded = await loadPolicySource({
    policyFile,
    workspace: process.env.GITHUB_WORKSPACE || process.cwd(),
    repository: process.env.GITHUB_REPOSITORY || "",
    sha: process.env.GITHUB_SHA || "",
    token,
  });
  log(`Loaded policy from ${loaded.location} (${loaded.source})`);
  const policy = parsePolicy(loaded.content);
  const compiled = compilePolicy(policy, {
    upstreamResolver,
    caCertPath: IRON_PROXY_CA_CERT,
    caKeyPath: IRON_PROXY_CA_KEY,
  });
  for (const warning of compiled.warnings) {
    core.warning(warning);
  }
  log(`Compiled policy: ${describeCompiledPolicy(compiled)}`);
  core.endGroup();

  // 2. Write the iron-proxy configuration.
  core.startGroup("Write iron-proxy configuration");
  writeProxyConfig(compiled.yaml);
  core.endGroup();

  // 3. Generate and trust the ephemeral CA (mitm mode only).
  if (compiled.tlsMode === "mitm") {
    core.startGroup("Generate ephemeral CA for TLS inspection");
    generateCa();
    installSystemCa();
    for (const [key, value] of Object.entries(caEnvironment())) {
      core.exportVariable(key, value);
    }
    core.endGroup();
  } else {
    log("TLS mode is sni-only: skipping CA generation (host-only inspection)");
  }

  // 4. Download, verify and install iron-proxy.
  core.startGroup("Install iron-proxy");
  const installed = installIronProxy({ version });
  if (!installed.signatureVerified) {
    core.warning(
      `iron-proxy v${installed.version} does not publish a GPG-signed checksums.txt.asc; ` +
        "the tarball was verified against the release checksums.txt only. " +
        "Use a release up to 0.42.0 for signed checksum verification."
    );
  }
  log(
    `Installed iron-proxy v${installed.version} ` +
      `(checksums signature: ${installed.signatureVerified ? "verified" : "not published"})`
  );
  core.endGroup();

  // 5. Stop systemd-resolved and point DNS at iron-proxy. This must happen
  // before iron-proxy starts: its DNS listener binds :53, which systemd-resolved
  // would otherwise occupy.
  core.startGroup("Route DNS through iron-proxy");
  const dnsBackup = await configureDns(run);
  core.endGroup();

  // 6. Start iron-proxy and verify its listeners are up.
  core.startGroup("Start iron-proxy");
  let startMode: "systemd" | "background";
  try {
    startMode = await startProxy({ logFile: IRON_PROXY_LOG_FILE });
  } catch (err) {
    // The runner agent now resolves through iron-proxy. If it never came up,
    // put the original DNS configuration back or the job can never report the
    // failure to GitHub.
    restoreDns(run, dnsBackup);
    core.endGroup();
    throw err;
  }
  log(`iron-proxy started (${startMode} mode)`);
  core.endGroup();

  // 7. Lock down egress with iptables/ip6tables.
  core.startGroup("Apply firewall rules");
  applyFirewall(run, compiled.passthroughCidrs);
  log(
    `Egress firewall active: ${compiled.mode} mode, ` +
      `${compiled.domains.length} host rules, ${compiled.rules.length} L7 rules, ` +
      `${compiled.cidrs.length} CIDR rules` +
      (compiled.passthroughCidrs.length > 0
        ? `, passthrough CIDRs: ${compiled.passthroughCidrs.join(", ")}`
        : "")
  );
  core.endGroup();

  // 8. Docker and sudo lockdown is deferred to the main step, which runs at
  // this action's position in the job. A pre step always runs before every
  // job step, so revoking sudo here would break setup actions that are
  // deliberately placed before this action (for example
  // tailscale/github-action). Save the requested lockdown for main instead.
  const username = os.userInfo().username;
  const policySummary = describeCompiledPolicy(compiled);
  core.saveState("username", username);
  core.saveState("disableDocker", disableDockerInput ? "true" : "false");
  core.saveState("disableSudo", disableSudoInput ? "true" : "false");

  core.saveState("mode", compiled.mode);
  core.saveState("tlsMode", compiled.tlsMode);
  core.saveState("logFile", IRON_PROXY_LOG_FILE);
  core.saveState("showFullPaths", showFullPaths ? "true" : "false");
  core.saveState("proxyStarted", "true");
  core.saveState("policyLocation", loaded.location);
  core.saveState("policySummary", policySummary);

  log(
    `Pre-step complete: mode=${compiled.mode}, tlsMode=${compiled.tlsMode}, ` +
      `log=${IRON_PROXY_LOG_FILE}`
  );

  return {
    mode: compiled.mode,
    tlsMode: compiled.tlsMode,
    logFile: IRON_PROXY_LOG_FILE,
    showFullPaths,
    proxyStarted: true,
    policyLocation: loaded.location,
    policySummary,
    username,
    disableDocker: disableDockerInput,
    disableSudo: disableSudoInput,
  };
}

