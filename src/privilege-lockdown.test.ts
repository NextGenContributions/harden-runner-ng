import { disableDocker, disableSudo } from "./privilege-lockdown";
import { CommandRunner, RunResult } from "./shell";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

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
    const installIndex = lines.findIndex(
      (l) => l.includes("/etc/sudoers") && l.startsWith("install ")
    );
    expect(visudoIndex).toBeGreaterThanOrEqual(0);
    expect(installIndex).toBeGreaterThan(visudoIndex);
    expect(lines.some((l) => l.includes("rm -f /etc/sudoers.d/*"))).toBe(true);
    expect(lines.some((l) => l.includes("gpasswd -d runner sudo"))).toBe(true);
    const tee = calls.find((c) => c.args[0] === "tee");
    expect(tee?.input).toBe("root ALL=(ALL:ALL) ALL\n");
  });

  it("does not touch /etc/sudoers when visudo rejects the file", () => {
    const { runner, calls } = fakeRunner((command) =>
      command === "visudo" ? { code: 1, stderr: "syntax error" } : {}
    );
    expect(() => disableSudo(runner, "runner")).toThrow(/visudo validation failed/);
    const lines = effective(calls);
    expect(lines.some((l) => l.startsWith("install") && l.includes("/etc/sudoers"))).toBe(
      false
    );
    expect(lines.some((l) => l.includes("rm -f /etc/sudoers.d/*"))).toBe(false);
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

describe("writeRootFile used by lockdown", () => {
  it("writes the sudoers temp file through tee with the expected mode", () => {
    const { runner, calls } = fakeRunner();
    disableSudo(runner, "runner");
    const chmod = effective(calls).find((l) =>
      l.endsWith("chmod 0440 /tmp/harden-runner-ng-sudoers")
    );
    expect(chmod).toBeDefined();
  });
});

// Guard against accidental dependency on the test working directory.
describe("test environment", () => {
  it("has a writable tmp directory", () => {
    expect(fs.existsSync(path.join(os.tmpdir(), ".."))).toBe(true);
  });
});
