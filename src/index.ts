/**
 * Main step: verify iron-proxy is healthy and report the active policy.
 *
 * Modification notice (Apache-2.0): rewritten in the harden-runner-ng fork;
 * the upstream monitor/telemetry logic was removed.
 */

import * as core from "@actions/core";
import * as fs from "fs";
import { ACTION_NAME, LOG_PREFIX } from "./constants";
import { run } from "./shell";

function log(message: string): void {
  core.info(`${LOG_PREFIX} ${message}`);
}

function main(): void {
  log(`${ACTION_NAME} main-step`);

  if (process.platform !== "linux") {
    throw new Error(
      `${ACTION_NAME} only supports Linux runners; detected '${process.platform}'.`
    );
  }

  const mode = core.getState("mode");
  const tlsMode = core.getState("tlsMode");
  const logFile = core.getState("logFile");
  const policySummary = core.getState("policySummary");

  if (core.getState("proxyStarted") !== "true") {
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
}

try {
  main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  core.setFailed(`${LOG_PREFIX} ${message}`);
}
