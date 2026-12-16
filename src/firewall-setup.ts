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
 * Frees UDP :53, points /etc/resolv.conf at iron-proxy and waits until the port
 * is actually free.
 *
 * Two measured runner behaviours make this more than a `systemctl stop`:
 *  - GitHub-hosted x64 runs systemd-resolved; stop returns before the socket is
 *    released, so the port must be polled.
 *  - GitHub-hosted arm64 runs a separate `dns-resolver` process on
 *    127.0.0.100:53, not systemd-resolved, so whatever unit owns the listener
 *    must be stopped too.
 *
 * On any failure the previous resolver configuration is restored before the
 * error is rethrown: otherwise the runner agent cannot resolve github.com and
 * the job never reports its own failure.
 */
export interface DnsBackup {
  resolvConf: string;
}

export async function configureDns(
  runner: CommandRunner,
  timeoutMs = 20000
): Promise<DnsBackup> {
  const previous = runRoot(runner, "cat", [RESOLV_CONF], {
    allowFailure: true,
  });
  const backup: DnsBackup = {
    resolvConf: previous.code === 0 ? previous.stdout : "",
  };

  try {
    stopDnsServices(runner);
    runRoot(runner, "bash", [
      "-c",
      `printf 'nameserver 127.0.0.1\\n' > ${RESOLV_CONF}`,
    ]);

    const deadline = Date.now() + timeoutMs;
    let attempt = 0;
    while (Date.now() < deadline) {
      if (isDnsPortFree(runner)) return backup;
      attempt += 1;
      // Re-issue the stop every ~2s in case a unit or socket restarted it.
      if (attempt % 8 === 0) {
        stopDnsServices(runner);
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }

    const listeners = runRoot(runner, "ss", ["-lunp", "sport = :53"], {
      allowFailure: true,
    });
    throw new Error(
      "UDP port 53 is still in use after stopping the runner's DNS services, so " +
        `iron-proxy cannot start its DNS listener. Listeners:\n${listeners.stdout.trim() || "(none reported)"}`
    );
  } catch (err) {
    restoreDns(runner, backup);
    throw err;
  }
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
    [
      "start",
      "systemd-resolved.socket",
      "systemd-resolved",
      "dns-resolver.service",
    ],
    { allowFailure: true }
  );
}

/**
 * Stops the known resolver units and, generically, whatever unit owns a UDP :53
 * listener (killing the PID when it is not a systemd unit).
 */
function stopDnsServices(runner: CommandRunner): void {
  runRoot(
    runner,
    "systemctl",
    [
      "stop",
      "systemd-resolved.socket",
      "systemd-resolved",
      "dns-resolver.service",
    ],
    { allowFailure: true }
  );
  runRoot(runner, "bash", ["-c", STOP_PORT53_HOLDERS], { allowFailure: true });
}

/**
 * Finds every process listening on UDP :53 and stops the owning systemd unit
 * (e.g. GitHub's arm64 runner image runs `dns-resolver` on 127.0.0.100:53).
 */
const STOP_PORT53_HOLDERS = [
  "pids=$(ss -lunpH 'sport = :53' | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u)",
  "for pid in $pids; do",
  '  unit=$(grep -o "[^/]*\\.service" /proc/$pid/cgroup 2>/dev/null | head -1)',
  '  if [ -n "$unit" ]; then',
  '    systemctl stop "$unit" 2>/dev/null || true',
  "  else",
  '    kill "$pid" 2>/dev/null || true',
  "  fi",
  "done",
].join("\n");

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
