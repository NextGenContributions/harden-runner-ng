/**
 * Parses iron-proxy audit logs and renders the job summary.
 *
 * Modification notice (Apache-2.0): new file in the harden-runner-ng fork;
 * the host/method/path roll-up is modelled on
 * ironsh/iron-proxy-action/summary/index.js (MIT).
 */

import {
  DetailSummary,
  EgressMode,
  HostSummary,
  TrafficAction,
  TrafficSummaryEntry,
} from "./interfaces";

interface RawLogLine {
  audit?: {
    host?: string;
    method?: string;
    path?: string;
    action?: string;
    status_code?: number;
  };
  request_transforms?: Array<{ annotations?: { action?: string } }>;
  tunnel?: {
    request_transforms?: Array<{ annotations?: { action?: string } }>;
  };
}

/**
 * Extracts audit entries from iron-proxy's JSONL log.
 *
 * Actions: `allow`, `would_block` (allowlist warn mode / WOULDBLOCK), `blocked`
 * (rejected), `error` (upstream or proxy error).
 */
export function parseLogLines(text: string): TrafficSummaryEntry[] {
  const entries: TrafficSummaryEntry[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let parsed: RawLogLine;
    try {
      parsed = JSON.parse(line) as RawLogLine;
    } catch {
      continue;
    }
    if (!parsed.audit) continue;
    const audit = parsed.audit;
    const transforms =
      parsed.request_transforms ?? parsed.tunnel?.request_transforms ?? [];
    const warned = transforms.some(
      (t) => t?.annotations?.action === "warn"
    );

    let action: TrafficAction;
    if (audit.action === "reject") {
      action = "blocked";
    } else if (warned) {
      action = "would_block";
    } else if (audit.action === "allow") {
      action = "allow";
    } else {
      action = "error";
    }

    const rawPath = (audit.path || "/").split("?")[0] || "/";
    entries.push({
      host: audit.host || "unknown",
      method: audit.method || "-",
      path: rawPath,
      action,
      statusCode: audit.status_code,
    });
  }
  return entries;
}

export function summarizeHosts(entries: TrafficSummaryEntry[]): HostSummary[] {
  const byHost = new Map<string, HostSummary>();
  for (const entry of entries) {
    let summary = byHost.get(entry.host);
    if (!summary) {
      summary = {
        host: entry.host,
        total: 0,
        allowed: 0,
        wouldBlock: 0,
        blocked: 0,
        errors: 0,
      };
      byHost.set(entry.host, summary);
    }
    summary.total += 1;
    if (entry.action === "allow") summary.allowed += 1;
    else if (entry.action === "would_block") summary.wouldBlock += 1;
    else if (entry.action === "blocked") summary.blocked += 1;
    else summary.errors += 1;
  }
  return Array.from(byHost.values()).sort(
    (a, b) => b.total - a.total || a.host.localeCompare(b.host)
  );
}

export function summarizeDetails(
  entries: TrafficSummaryEntry[]
): DetailSummary[] {
  const counts = new Map<string, DetailSummary>();
  for (const entry of entries) {
    const key = `${entry.host}\t${entry.method}\t${entry.path}\t${entry.action}`;
    const existing = counts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      counts.set(key, {
        host: entry.host,
        method: entry.method,
        path: entry.path,
        action: entry.action,
        count: 1,
      });
    }
  }
  return Array.from(counts.values()).sort(
    (a, b) => b.count - a.count || a.host.localeCompare(b.host)
  );
}

export function truncateHost(host: string, max = 64): string {
  return host.length > max ? host.slice(0, max - 1) + "…" : host;
}

export function truncatePath(path: string, max = 64): string {
  return path.length > max ? "…" + path.slice(-(max - 1)) : path;
}

function escapeCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function actionLabel(action: TrafficAction): string {
  switch (action) {
    case "allow":
      return "ALLOWED";
    case "would_block":
      return "WOULDBLOCK";
    case "blocked":
      return "BLOCKED";
    default:
      return "ERROR";
  }
}

export interface RenderSummaryOptions {
  mode: EgressMode;
  entries: TrafficSummaryEntry[];
  showFullPaths: boolean;
  maxDetailRows?: number;
}

export function renderMarkdownSummary(options: RenderSummaryOptions): string {
  const { mode, entries, showFullPaths } = options;
  const maxDetailRows = options.maxDetailRows ?? 200;
  const lines: string[] = [];

  lines.push("## Harden-Runner NG egress summary");
  lines.push("");
  lines.push(`Policy mode: **${mode}**`);
  lines.push("");

  if (entries.length === 0) {
    lines.push("No iron-proxy traffic recorded.");
    lines.push("");
    return lines.join("\n");
  }

  const hosts = summarizeHosts(entries);
  const allowed = entries.filter((e) => e.action === "allow").length;
  const wouldBlock = entries.filter((e) => e.action === "would_block").length;
  const blocked = entries.filter((e) => e.action === "blocked").length;
  const errors = entries.filter((e) => e.action === "error").length;

  lines.push(
    `${entries.length} requests recorded: ${allowed} allowed, ` +
      `${wouldBlock} would be blocked (WOULDBLOCK), ${blocked} blocked` +
      (errors > 0 ? `, ${errors} errors` : "") +
      "."
  );
  lines.push("");
  lines.push("| Host | Requests | Allowed | WOULDBLOCK | Blocked |");
  lines.push("| --- | ---: | ---: | ---: | ---: |");
  for (const host of hosts) {
    lines.push(
      `| ${escapeCell(truncateHost(host.host))} | ${host.total} | ${host.allowed} | ` +
        `${host.wouldBlock} | ${host.blocked} |`
    );
  }
  lines.push("");

  const detail = summarizeDetails(entries);
  if (detail.length > 0) {
    lines.push("### Request detail");
    lines.push("");
    lines.push("| Host | Method | Path | Result | Count |");
    lines.push("| --- | --- | --- | --- | ---: |");
    for (const row of detail.slice(0, maxDetailRows)) {
      const path = showFullPaths ? row.path : truncatePath(row.path, 40);
      lines.push(
        `| ${escapeCell(truncateHost(row.host))} | ${escapeCell(row.method)} | ` +
          `${escapeCell(showFullPaths ? path : truncatePath(path, 64))} | ` +
          `${actionLabel(row.action)} | ${row.count} |`
      );
    }
    if (detail.length > maxDetailRows) {
      lines.push("");
      lines.push(
        `_${detail.length - maxDetailRows} more distinct request(s) omitted; see the iron-proxy log on the runner._`
      );
    }
    lines.push("");
  }

  return lines.join("\n");
}

export interface SummaryCounts {
  total: number;
  allowed: number;
  wouldBlock: number;
  blocked: number;
  errors: number;
}

export function countEntries(entries: TrafficSummaryEntry[]): SummaryCounts {
  return {
    total: entries.length,
    allowed: entries.filter((e) => e.action === "allow").length,
    wouldBlock: entries.filter((e) => e.action === "would_block").length,
    blocked: entries.filter((e) => e.action === "blocked").length,
    errors: entries.filter((e) => e.action === "error").length,
  };
}
