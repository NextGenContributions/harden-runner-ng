import { disableDocker, disableSudo } from "./privilege-lockdown";
import { CommandRunner, RunResult } from "./shell";

interface Recorded {
  command: string;
  args: string[];
  input?: string;
}

function fakeRunner(
  handler?: (command: string, args: string[]) => Partial<RunResult>
): { runner: CommandRunner; calls: Recorded[] } {
  const calls: Recorded[] = [];
  const runner: CommandRunner = (command, args, options) => {
    calls.push({ command, args, input: options?.input });
    const effectiveCommand = command === "sudo" ? args[0] : command;
    const effectiveArgs = command === "sudo" ? args.slice(1) : args;
    const override = handler?.(effectiveCommand, effectiveArgs) ?? {};
    return { command, args, stdout: "", stderr: "", code: 0, ...override };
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

describe("disableSudo", () => {
  it("validates the replacement sudoers file before installing it", () => {
    const { runner, calls } = fakeRunner();
    disableSudo(runner, "runner");
    const lines = effective(calls);
    const visudoIndex = lines.findIndex((l) => l.startsWith("visudo -cf"));
    expect(visudoIndex).toBeGreaterThanOrEqual(0);

    // The destructive part must be a single `sudo bash -c` invocation so the
    // remaining sudo calls do not need the revoked passwordless grant.
    const bashCall = calls.find(
      (c) => c.command === "sudo" && c.args[0] === "bash"
    );
    expect(bashCall).toBeDefined();
    expect(lines.indexOf(effective([bashCall as Recorded])[0])).toBeGreaterThan(
      visudoIndex
    );
    const script = (bashCall as Recorded).args.at(-1) ?? "";
    expect(script).toContain(
      "install -m 0440 -o root -g root /tmp/harden-runner-ng-sudoers /etc/sudoers"
    );
    expect(script).toContain("rm -f /etc/sudoers.d/*");
    expect(script).toContain("gpasswd -d runner sudo");

    // No separate sudo call may come after the combined bash script.
    const bashCallIndex = calls.findIndex(
      (c) => c.command === "sudo" && c.args[0] === "bash"
    );
    expect(
      calls.slice(bashCallIndex + 1).some((c) => c.command === "sudo")
    ).toBe(false);

    const tee = calls.find((c) => c.args[0] === "tee");
    expect(tee?.input).toBe("root ALL=(ALL:ALL) ALL\n");
  });

  it("does not touch /etc/sudoers when visudo rejects the file", () => {
    const { runner, calls } = fakeRunner((command) =>
      command === "visudo" ? { code: 1, stderr: "syntax error" } : {}
    );
    expect(() => disableSudo(runner, "runner")).toThrow(
      /visudo validation failed/
    );
    expect(
      calls.some((c) => c.command === "sudo" && c.args[0] === "bash")
    ).toBe(false);
  });

  it("rejects suspicious usernames", () => {
    const { runner } = fakeRunner();
    expect(() => disableSudo(runner, "runner; rm -rf /")).toThrow(
      /suspicious username/
    );
  });
});

describe("disableDocker", () => {
  it("stops docker/containerd, removes group membership and locks sockets", () => {
    const { runner, calls } = fakeRunner();
    disableDocker(runner, "runner");
    const lines = effective(calls);
    expect(lines).toContain(
      "systemctl stop docker.socket docker.service containerd.service"
    );
    expect(lines).toContain("gpasswd -d runner docker");
    expect(lines.some((l) => l.includes("chmod 000 /var/run/docker.sock"))).toBe(
      true
    );
    expect(
      lines.some((l) => l.includes("chmod 000 /run/containerd/containerd.sock"))
    ).toBe(true);
    expect(calls.length).toBeGreaterThanOrEqual(4);
  });
});
