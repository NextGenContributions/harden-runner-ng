/**
 * DNS and iptables lockdown.
 *
 * Modification notice (Apache-2.0): new file in the harden-runner-ng fork.
 * The DNS/iptables approach is ported from ironsh/iron-proxy-action (MIT); see
 * THIRD_PARTY_LICENSES.md. Deviations from the design plan are documented in
 * docs/design-deviations.md: iron-proxy listens on :53/:80/:443 and routes
 * clients via DNS answers pointing at 127.0.0.1, so there is no transparent
 * REDIRECT; enforcement is via default-deny OUTPUT rules.
 */

import { RESOLV_CONF } from "./constants";
import { CommandRunner, runRoot } from "./shell";

/**
 * Builds the iptables/ip6tables argv lists implementing default-deny egress.
 *
 * Allowed: loopback (proxy listeners), root (iron-proxy upstream connections),
 * established/related flows, and explicit passthrough CIDRs. Everything else —
 * direct IP traffic, SSH on port 22, direct DNS, any other protocol — is
 * rejected.
 */
export function buildFirewallRules(passthroughCidrs: string[]): string[][] {
  const v4 = passthroughCidrs.filter((cidr) => !cidr.includes(":"));
  const v6 = passthroughCidrs.filter((cidr) => cidr.includes(":"));
  const rules: string[][] = [];

  rules.push(["iptables", "-w", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]);
  rules.push([
    "iptables",
    "-w",
    "-A",
    "OUTPUT",
    "-m",
    "owner",
    "--uid-owner",
    "0",
    "-j",
    "ACCEPT",
  ]);
  rules.push([
    "iptables",
    "-w",
    "-A",
    "OUTPUT",
    "-m",
    "conntrack",
    "--ctstate",
    "ESTABLISHED,RELATED",
    "-j",
    "ACCEPT",
  ]);
  for (const cidr of v4) {
    rules.push(["iptables", "-w", "-A", "OUTPUT", "-d", cidr, "-j", "ACCEPT"]);
  }
  rules.push([
    "iptables",
    "-w",
    "-A",
    "OUTPUT",
    "-j",
    "REJECT",
    "--reject-with",
    "icmp-port-unreachable",
  ]);

  rules.push(["ip6tables", "-w", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]);
  rules.push([
    "ip6tables",
    "-w",
    "-A",
    "OUTPUT",
    "-m",
    "owner",
    "--uid-owner",
    "0",
    "-j",
    "ACCEPT",
  ]);
  rules.push([
    "ip6tables",
    "-w",
    "-A",
    "OUTPUT",
    "-m",
    "conntrack",
    "--ctstate",
    "ESTABLISHED,RELATED",
    "-j",
    "ACCEPT",
  ]);
  for (const cidr of v6) {
    rules.push(["ip6tables", "-w", "-A", "OUTPUT", "-d", cidr, "-j", "ACCEPT"]);
  }
  rules.push([
    "ip6tables",
    "-w",
    "-A",
    "OUTPUT",
    "-j",
    "REJECT",
    "--reject-with",
    "icmp6-port-unreachable",
  ]);

  return rules;
}

/**
 * Stops systemd-resolved (including its socket unit so socket activation cannot
 * bring it back), points /etc/resolv.conf at iron-proxy, and waits until UDP
 * :53 is actually free.
 *
 * Measured failure on the arm64 runner: `systemctl stop systemd-resolved`
 * returns before the socket is released, and iron-proxy then dies with
 * `dns: listen udp :53: bind: address already in use`. Polling makes the
 * handover deterministic.
 */
export interface DnsBackup {
  resolvConf: string;
}

export async function configureDns(
  runner: CommandRunner,
  timeoutMs = 15000
): Promise<DnsBackup> {
  const previous = runRoot(runner, "cat", [RESOLV_CONF], {
    allowFailure: true,
  });
  const backup: DnsBackup = {
    resolvConf: previous.code === 0 ? previous.stdout : "",
  };
  stopResolved(runner);
  runRoot(runner, "bash", [
    "-c",
    `printf 'nameserver 127.0.0.1\\n' > ${RESOLV_CONF}`,
  ]);

  const deadline = Date.now() + timeoutMs;
  let attempt = 0;
  while (Date.now() < deadline) {
    if (isDnsPortFree(runner)) return backup;
    attempt += 1;
    // Re-issue the stop every ~2s in case socket activation restarted it.
    if (attempt % 8 === 0) {
      stopResolved(runner);
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }

  const listeners = runRoot(runner, "ss", ["-lunp", "sport = :53"], {
    allowFailure: true,
  });
  throw new Error(
    "UDP port 53 is still in use after stopping systemd-resolved, so iron-proxy " +
      `cannot start its DNS listener. Listeners:\n${listeners.stdout.trim() || "(none reported)"}`
  );
}

/**
 * Restores the original /etc/resolv.conf and restarts systemd-resolved. Used
 * when the pre step fails after DNS was redirected but before iron-proxy is
 * serving: without it the runner agent cannot resolve anything and the job
 * never reports its failure.
 */
export function restoreDns(runner: CommandRunner, backup: DnsBackup): void {
  const content =
    backup.resolvConf && backup.resolvConf.trim().length > 0
      ? backup.resolvConf
      : "nameserver 127.0.0.53\n";
  runRoot(runner, "tee", [RESOLV_CONF], { input: content });
  runRoot(
    runner,
    "systemctl",
    ["start", "systemd-resolved.socket", "systemd-resolved"],
    { allowFailure: true }
  );
}

function stopResolved(runner: CommandRunner): void {
  runRoot(
    runner,
    "systemctl",
    ["stop", "systemd-resolved.socket", "systemd-resolved"],
    { allowFailure: true }
  );
}

/** Returns true when nothing is listening on UDP :53 (or ss is unavailable). */
export function isDnsPortFree(runner: CommandRunner): boolean {
  const ss = runRoot(runner, "ss", ["-lunH", "sport = :53"], {
    allowFailure: true,
  });
  if (ss.code !== 0) return true;
  return ss.stdout.trim() === "";
}

export function applyFirewall(
  runner: CommandRunner,
  passthroughCidrs: string[]
): void {
  for (const argv of buildFirewallRules(passthroughCidrs)) {
    runRoot(runner, argv[0], argv.slice(1));
  }
  verifyFirewall(runner);
}

export function verifyFirewall(runner: CommandRunner): void {
  for (const [command, expected] of [
    ["iptables", "icmp-port-unreachable"],
    ["ip6tables", "icmp6-port-unreachable"],
  ] as const) {
    const listing = runRoot(runner, command, ["-w", "-S", "OUTPUT"]);
    if (!listing.stdout.includes(expected)) {
      throw new Error(
        `Firewall verification failed: '${command} -S OUTPUT' does not contain the ${expected} reject rule.`
      );
    }
  }
}
