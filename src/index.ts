/**
 * Main step: verify iron-proxy is healthy and report the active policy.
 *
 * Modification notice (Apache-2.0): rewritten in the harden-runner-ng fork;
 * the upstream monitor/telemetry logic was removed.
 */

import * as core from "@actions/core";
import * as fs from "fs";
import * as os from "os";
import { ACTION_NAME, LOG_PREFIX } from "./constants";
import { run } from "./shell";
import { disableDocker, disableSudo } from "./privilege-lockdown";
import { runSetup } from "./setup-core";

function log(message: string): void {
  core.info(`${LOG_PREFIX} ${message}`);
}

async function main(): Promise<void> {
  log(`${ACTION_NAME} main-step`);

  // With defer-setup, the pre step only saved state; run the full setup now
  // and remember its result directly (core.getState reads the env snapshot
  // from process start and would not see values saved by runSetup now).
  const deferred = core.getState("deferred") === "true";
  const setupResult = deferred ? await runSetup() : undefined;

  if (process.platform !== "linux") {
    throw new Error(
      `${ACTION_NAME} only supports Linux runners; detected '${process.platform}'.`
    );
  }

  const mode = setupResult?.mode ?? core.getState("mode");
  const tlsMode = setupResult?.tlsMode ?? core.getState("tlsMode");
  const logFile = setupResult?.logFile ?? core.getState("logFile");
  const policySummary = setupResult?.policySummary ?? core.getState("policySummary");
  const proxyStarted = setupResult?.proxyStarted ?? core.getState("proxyStarted") === "true";

  if (!proxyStarted) {
    throw new Error(
      `iron-proxy was not started by the pre step (state: proxyStarted=${core.getState("proxyStarted") || "unset"}).`
    );
  }

  // Health check: the systemd unit or the detached process must be running.
  const systemctl = run("systemctl", ["is-active", "iron-proxy"], {
    allowFailure: true,
  });
  const pgrep = run("pgrep", ["-x", "iron-proxy"], { allowFailure: true });
  if (systemctl.stdout.trim() !== "active" && pgrep.code !== 0) {
    throw new Error(
      "iron-proxy is not running (systemctl is-active != active and pgrep found no process)."
    );
  }
  if (logFile && !fs.existsSync(logFile)) {
    throw new Error(`iron-proxy log file '${logFile}' is missing.`);
  }

  log(`iron-proxy is running; policy mode=${mode || "unknown"} tlsMode=${tlsMode || "unknown"}`);
  if (policySummary) {
    log(`Active policy: ${policySummary}`);
  }
  if (logFile) {
    log(`Traffic log: ${logFile}`);
  }

  // Lock down Docker and sudo now, at this action's position in the job.
  // Setup steps placed before this action (for example tailscale/github-action)
  // have had their chance to use sudo; nothing after this step can undo the
  // firewall. Docker must be locked down before sudo is revoked because
  // disableDocker still needs the passwordless-sudo grant.
  const username =
    setupResult?.username ?? (core.getState("username") || os.userInfo().username);
  const disableDockerRequested =
    setupResult?.disableDocker ?? core.getState("disableDocker") === "true";
  const disableSudoRequested =
    setupResult?.disableSudo ?? core.getState("disableSudo") === "true";
  if (disableDockerRequested) {
    core.startGroup("Disable Docker access");
    disableDocker(run, username);
    log(`Stopped Docker/containerd and locked sockets (user '${username}')`);
    core.endGroup();
  }
  if (disableSudoRequested) {
    core.startGroup("Revoke sudo");
    disableSudo(run, username);
    log(`Revoked sudo for '${username}'`);
    core.endGroup();
  }
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  core.setFailed(`${LOG_PREFIX} ${message}`);
});
