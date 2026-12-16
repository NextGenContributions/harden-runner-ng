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

export function configureDns(runner: CommandRunner): void {
  // Free port 53 for iron-proxy's DNS listener.
  runRoot(runner, "systemctl", ["stop", "systemd-resolved"], {
    allowFailure: true,
  });
  runRoot(runner, "bash", [
    "-c",
    `printf 'nameserver 127.0.0.1\\n' > ${RESOLV_CONF}`,
  ]);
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
