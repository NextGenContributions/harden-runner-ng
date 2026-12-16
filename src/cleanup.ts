/**
 * Post step: parse the iron-proxy audit log and render the job summary.
 * Runs even when earlier steps failed; never fails the job itself.
 *
 * Modification notice (Apache-2.0): rewritten in the harden-runner-ng fork;
 * the upstream telemetry/cleanup logic was removed.
 */

import * as core from "@actions/core";
import * as fs from "fs";
import { IRON_PROXY_LOG_FILE, LOG_PREFIX } from "./constants";
import { EgressMode } from "./interfaces";
import {
  countEntries,
  parseLogLines,
  renderMarkdownSummary,
  summarizeHosts,
} from "./summary";

async function main(): Promise<void> {
  core.info(`${LOG_PREFIX} post-step`);

  const logFile = core.getState("logFile") || IRON_PROXY_LOG_FILE;
  const mode = (core.getState("mode") || "unknown") as EgressMode;
  const showFullPaths = core.getState("showFullPaths") !== "false";

  if (core.getState("proxyStarted") !== "true") {
    core.info(`${LOG_PREFIX} pre step did not start iron-proxy; skipping summary.`);
    return;
  }

  let rawLog = "";
  try {
    if (fs.existsSync(logFile)) {
      rawLog = fs.readFileSync(logFile, "utf8");
    } else {
      core.warning(`iron-proxy log file '${logFile}' was not found.`);
    }
  } catch (err) {
    core.warning(
      `Could not read iron-proxy log '${logFile}': ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }

  const entries = parseLogLines(rawLog);
  const counts = countEntries(entries);
  const markdown = renderMarkdownSummary({ mode, entries, showFullPaths });

  core.setOutput("allowed-count", counts.allowed);
  core.setOutput("would-block-count", counts.wouldBlock);
  core.setOutput("blocked-count", counts.blocked);
  core.setOutput("total-count", counts.total);

  core.info(
    `${LOG_PREFIX} egress summary: total=${counts.total} allowed=${counts.allowed} ` +
      `would_block=${counts.wouldBlock} blocked=${counts.blocked}` +
      (counts.errors > 0 ? ` errors=${counts.errors}` : "")
  );
  for (const host of summarizeHosts(entries).slice(0, 15)) {
    core.info(
      `${LOG_PREFIX}   ${host.host}: total=${host.total} allowed=${host.allowed} ` +
        `would_block=${host.wouldBlock} blocked=${host.blocked}`
    );
  }

  try {
    await core.summary.addRaw(markdown, true).write();
  } catch (err) {
    core.warning(
      `Could not write job summary: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

main().catch((err) => {
  core.warning(
    `${LOG_PREFIX} post-step failed to build summary: ${
      err instanceof Error ? err.message : String(err)
    }`
  );
});
