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
const SUDOERS_DIR = "/etc/sudoers.d";
const SUDOERS_TMP = "/tmp/harden-runner-ng-sudoers";

const USERNAME_RE = /^[a-zA-Z_][a-zA-Z0-9_.-]*$/;

export function disableSudo(runner: CommandRunner, username: string): void {
  if (!USERNAME_RE.test(username)) {
    throw new Error(
      `Refusing to revoke sudo for suspicious username '${username}'.`
    );
  }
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
  // Everything that removes the runner's sudo rights must run inside ONE
  // `sudo bash -c` call: replacing /etc/sudoers or deleting /etc/sudoers.d/*
  // removes the passwordless-sudo grant for the next `sudo` invocation, so a
  // sequence of separate `sudo` commands fails mid-way with "a password is
  // required".
  const script = [
    `install -m 0440 -o root -g root ${SUDOERS_TMP} ${SUDOERS_FILE}`,
    `rm -f ${SUDOERS_DIR}/*`,
    `rm -f ${SUDOERS_TMP}`,
    `gpasswd -d ${username} sudo || true`,
  ].join(" && ");
  runRoot(runner, "bash", ["-c", script]);
}

export function disableDocker(runner: CommandRunner, username: string): void {
  if (!USERNAME_RE.test(username)) {
    throw new Error(
      `Refusing to disable Docker for suspicious username '${username}'.`
    );
  }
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
