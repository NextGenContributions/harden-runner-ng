/**
 * Pre-step entry point. Normally runs the full firewall setup here (before
 * every job step). With `defer-setup: true`, it only records state and lets
 * the main step run the setup at this action's position in the job so that
 * trusted setup steps placed earlier (for example tailscale/github-action)
 * can use sudo and DNS before the firewall takes over.
 */

import * as core from "@actions/core";
import { ACTION_NAME, LOG_PREFIX } from "./constants";
import { runSetup } from "./setup-core";

async function main(): Promise<void> {
  if (core.getBooleanInput("defer-setup")) {
    core.saveState("deferred", "true");
    core.info(`${LOG_PREFIX} ${ACTION_NAME} pre-step: setup deferred to main step`);
    return;
  }
  core.saveState("deferred", "false");
  await runSetup();
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  core.setFailed(`${LOG_PREFIX} ${message}`);
});
