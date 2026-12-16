/**
 * Tamper resistance: revoke sudo and stop Docker/containerd access so later
 * workflow steps cannot bypass the egress proxy.
 *
 * Modification notice (Apache-2.0): new file in the harden-runner-ng fork;
 * behaviour mirrors the lockdown in ironsh/iron-proxy-action (MIT).
 */

import { CommandRunner, runRoot } from "./shell";
import { writeRootFile } from "./proxy-setup";

const SUDOERS_FILE = "/etc/sudoers";
const SUDOERS_TMP = "/tmp/harden-runner-ng-sudoers";

export function disableSudo(runner: CommandRunner, username: string): void {
  // Validate the replacement file before installing it so a broken sudoers
  // file can never leave the runner without a working root.
  writeRootFile(runner, SUDOERS_TMP, "root ALL=(ALL:ALL) ALL\n", "0440");
  const check = runRoot(runner, "visudo", ["-cf", SUDOERS_TMP], {
    allowFailure: true,
  });
  if (check.code !== 0) {
    throw new Error(
      `Refusing to replace ${SUDOERS_FILE}: visudo validation failed: ${check.stderr.trim()}`
    );
  }
  runRoot(runner, "bash", ["-c", "rm -f /etc/sudoers.d/*"]);
  runRoot(runner, "install", [
    "-m",
    "0440",
    "-o",
    "root",
    "-g",
    "root",
    SUDOERS_TMP,
    SUDOERS_FILE,
  ]);
  runRoot(runner, "rm", ["-f", SUDOERS_TMP]);
  runRoot(runner, "gpasswd", ["-d", username, "sudo"], { allowFailure: true });
}

export function disableDocker(runner: CommandRunner, username: string): void {
  runRoot(
    runner,
    "systemctl",
    ["stop", "docker.socket", "docker.service", "containerd.service"],
    { allowFailure: true }
  );
  runRoot(runner, "gpasswd", ["-d", username, "docker"], {
    allowFailure: true,
  });
  for (const socket of [
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
  ]) {
    runRoot(runner, "bash", [
      "-c",
      `if [ -e ${socket} ]; then chown root:root ${socket} && chmod 000 ${socket}; fi`,
    ]);
  }
}
