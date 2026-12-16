import {
  applyFirewall,
  buildFirewallRules,
  isDnsPortFree,
} from "./firewall-setup";
import { CommandRunner, RunResult } from "./shell";

interface Recorded {
  command: string;
  args: string[];
}

function fakeRunner(
  handler?: (command: string, args: string[]) => Partial<RunResult>
): { runner: CommandRunner; calls: Recorded[] } {
  const calls: Recorded[] = [];
  const runner: CommandRunner = (command, args) => {
    calls.push({ command, args });
    // Drop the sudo prefix to compare the effective command.
    const effectiveCommand = command === "sudo" ? args[0] : command;
    const effectiveArgs = command === "sudo" ? args.slice(1) : args;
    const override = handler?.(effectiveCommand, effectiveArgs) ?? {};
    return {
      command,
      args,
      stdout: "",
      stderr: "",
      code: 0,
      ...override,
    };
  };
  return { runner, calls };
}

function effective(calls: Recorded[]): string[] {
  return calls.map(({ command, args }) => {
    const cmd = command === "sudo" ? args[0] : command;
    const cmdArgs = command === "sudo" ? args.slice(1) : args;
    return [cmd, ...cmdArgs].join(" ");
  });
}

describe("buildFirewallRules", () => {
  it("allows loopback, root, established and rejects the rest on IPv4 and IPv6", () => {
    const rules = buildFirewallRules([]).map((r) => r.join(" "));
    expect(rules).toContain("iptables -w -A OUTPUT -o lo -j ACCEPT");
    expect(rules).toContain(
      "iptables -w -A OUTPUT -m owner --uid-owner 0 -j ACCEPT"
    );
    expect(rules).toContain(
      "iptables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    );
    expect(rules).toContain(
      "iptables -w -A OUTPUT -j REJECT --reject-with icmp-port-unreachable"
    );
    expect(rules).toContain("ip6tables -w -A OUTPUT -o lo -j ACCEPT");
    expect(rules).toContain(
      "ip6tables -w -A OUTPUT -j REJECT --reject-with icmp6-port-unreachable"
    );
    // The reject rules are the last rule per table, after all ACCEPTs.
    const v4Reject = rules.findIndex((r) => r.startsWith("iptables") && r.includes("-j REJECT"));
    const v6Reject = rules.findIndex((r) => r.startsWith("ip6tables") && r.includes("-j REJECT"));
    expect(v4Reject).toBeGreaterThan(0);
    expect(v6Reject).toBeGreaterThan(v4Reject);
  });

  it("inserts passthrough CIDR exemptions before the reject", () => {
    const rules = buildFirewallRules(["100.64.0.0/10", "fd7a:115c:a1e0::/48"]).map(
      (r) => r.join(" ")
    );
    const v4Pass = rules.indexOf("iptables -w -A OUTPUT -d 100.64.0.0/10 -j ACCEPT");
    const v4Reject = rules.findIndex((r) => r.startsWith("iptables") && r.includes("-j REJECT"));
    expect(v4Pass).toBeGreaterThan(0);
    expect(v4Pass).toBeLessThan(v4Reject);
    const v6Pass = rules.indexOf("ip6tables -w -A OUTPUT -d fd7a:115c:a1e0::/48 -j ACCEPT");
    expect(v6Pass).toBeGreaterThan(v4Reject);
    const v6Reject = rules.findIndex((r) => r.startsWith("ip6tables") && r.includes("-j REJECT"));
    expect(v6Pass).toBeLessThan(v6Reject);
  });
});

describe("isDnsPortFree", () => {
  it("is true when ss reports no UDP :53 listener", () => {
    const { runner } = fakeRunner((command, args) =>
      command === "ss" && args.includes("-lunH") ? { stdout: "" } : {}
    );
    expect(isDnsPortFree(runner)).toBe(true);
  });

  it("is false while systemd-resolved still holds :53", () => {
    const { runner } = fakeRunner((command, args) =>
      command === "ss" && args.includes("-lunH")
        ? { stdout: "UNCONN 0 0 127.0.0.53:53 0.0.0.0:*\n" }
        : {}
    );
    expect(isDnsPortFree(runner)).toBe(false);
  });

  it("assumes free when ss is unavailable", () => {
    const { runner } = fakeRunner((command) =>
      command === "ss" ? { code: 1 } : {}
    );
    expect(isDnsPortFree(runner)).toBe(true);
  });
});

describe("applyFirewall", () => {
  it("applies every rule and verifies the OUTPUT chains", () => {
    const { runner, calls } = fakeRunner((command, args) => {
      if (args.includes("-S") && command === "iptables") {
        return { stdout: "-A OUTPUT -j REJECT --reject-with icmp-port-unreachable\n" };
      }
      if (args.includes("-S") && command === "ip6tables") {
        return { stdout: "-A OUTPUT -j REJECT --reject-with icmp6-port-unreachable\n" };
      }
      return {};
    });
    applyFirewall(runner, ["100.64.0.0/10"]);
    const lines = effective(calls);
    expect(lines.some((l) => l.includes("-d 100.64.0.0/10 -j ACCEPT"))).toBe(true);
    expect(lines.some((l) => l.includes("iptables -w -S OUTPUT"))).toBe(true);
    expect(lines.some((l) => l.includes("ip6tables -w -S OUTPUT"))).toBe(true);
  });

  it("fails verification when the reject rule is missing", () => {
    const { runner } = fakeRunner((command, args) => {
      if (args.includes("-S")) return { stdout: "-P OUTPUT ACCEPT\n" };
      return {};
    });
    expect(() => applyFirewall(runner, [])).toThrow(/Firewall verification failed/);
  });
});
