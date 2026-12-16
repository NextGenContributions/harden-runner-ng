/**
 * Shell execution helpers. All privileged system setup goes through a
 * CommandRunner so unit tests can assert on exact commands without touching
 * the host.
 *
 * Modification notice (Apache-2.0): new file in the harden-runner-ng fork.
 */

import * as cp from "child_process";
import * as core from "@actions/core";

export interface RunOptions {
  /** Return a non-zero result instead of throwing. */
  allowFailure?: boolean;
  /** Data written to stdin. */
  input?: string;
  /** Extra environment variables. */
  env?: NodeJS.ProcessEnv;
}

export interface RunResult {
  command: string;
  args: string[];
  stdout: string;
  stderr: string;
  code: number;
}

export type CommandRunner = (
  command: string,
  args: string[],
  options?: RunOptions
) => RunResult;

export function run(
  command: string,
  args: string[],
  options: RunOptions = {}
): RunResult {
  core.debug(`exec: ${command} ${args.join(" ")}`);
  const result = cp.spawnSync(command, args, {
    encoding: "utf8",
    input: options.input,
    env: options.env ? { ...process.env, ...options.env } : process.env,
    maxBuffer: 64 * 1024 * 1024,
  });
  const stdout = result.stdout ?? "";
  const stderr = result.stderr ?? "";
  const code = result.status ?? 1;
  if (result.error) {
    if (options.allowFailure) {
      return { command, args, stdout, stderr: stderr + result.error.message, code };
    }
    throw new Error(
      `Command failed: ${command} ${args.join(" ")}: ${result.error.message}`
    );
  }
  if (code !== 0 && !options.allowFailure) {
    throw new Error(
      `Command failed (exit ${code}): ${command} ${args.join(" ")}\n${stderr.trim() || stdout.trim()}`
    );
  }
  return { command, args, stdout, stderr, code };
}

export function isRoot(): boolean {
  return typeof process.getuid === "function" && process.getuid() === 0;
}

/**
 * Build the argv needed to run a command as root. On GitHub-hosted runners
 * setup runs as the passwordless-sudo `runner` user; on self-hosted runners it
 * may already be root.
 */
export function rootArgv(command: string, args: string[]): [string, string[]] {
  if (isRoot()) {
    return [command, args];
  }
  return ["sudo", [command, ...args]];
}

/** Run a command as root using the provided runner. */
export function runRoot(
  runner: CommandRunner,
  command: string,
  args: string[],
  options: RunOptions = {}
): RunResult {
  const [cmd, cmdArgs] = rootArgv(command, args);
  return runner(cmd, cmdArgs, options);
}
