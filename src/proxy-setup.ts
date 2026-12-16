/**
 * Installs and starts iron-proxy plus its ephemeral CA.
 *
 * Modification notice (Apache-2.0): new file in the harden-runner-ng fork.
 * The release verification flow (checksums.txt + GPG signature) and the
 * openssl CA generation are ported from ironsh/iron-proxy-action (MIT,
 * Copyright (c) 2026 Ironwire Systems LLC); see THIRD_PARTY_LICENSES.md.
 */

import * as fs from "fs";
import * as net from "net";
import * as os from "os";
import * as path from "path";
import {
  IRON_PROXY_BIN,
  IRON_PROXY_CA_CERT,
  IRON_PROXY_CA_DIR,
  IRON_PROXY_CA_KEY,
  IRON_PROXY_CONFIG_FILE,
  IRON_PROXY_DIR,
  IRON_PROXY_LOG_FILE,
  IRON_PROXY_REPO,
  IRON_PROXY_SERVICE,
  IRON_PROXY_UNIT_FILE,
  SYSTEM_CA_BUNDLE,
  SYSTEM_CA_FILE,
} from "./constants";
import {
  IRON_PROXY_SIGNING_KEY_ARMORED,
  IRON_PROXY_SIGNING_KEY_FINGERPRINT,
} from "./iron-proxy-signing-key";
import { CommandRunner, run, runRoot } from "./shell";

export function detectArch(): "amd64" | "arm64" {
  if (process.arch === "x64") return "amd64";
  if (process.arch === "arm64") return "arm64";
  throw new Error(
    `Unsupported CPU architecture '${process.arch}': harden-runner-ng supports x64 and arm64 Linux runners.`
  );
}

export interface InstallIronProxyOptions {
  version: string;
  runner?: CommandRunner;
  downloadBaseUrl?: string;
}

export interface InstallIronProxyResult {
  version: string;
  /** True when checksums.txt was verified against the maintainer GPG key. */
  signatureVerified: boolean;
}

/**
 * Downloads the iron-proxy release tarball, verifies the release checksums are
 * signed by the iron-proxy maintainer key when the release publishes
 * checksums.txt.asc, verifies the tarball SHA-256, and installs the binary to
 * /usr/local/bin/iron-proxy.
 */
export function installIronProxy(
  options: InstallIronProxyOptions
): InstallIronProxyResult {
  const runner = options.runner ?? run;
  const version = options.version.replace(/^v/, "");
  if (!/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(
      `Invalid iron-proxy version '${options.version}'. Expected a SemVer release such as 0.64.0.`
    );
  }
  const arch = detectArch();
  const asset = `iron-proxy_${version}_linux_${arch}.tar.gz`;
  const baseUrl =
    options.downloadBaseUrl ??
    `https://github.com/${IRON_PROXY_REPO}/releases/download/v${version}`;

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "iron-proxy-"));
  try {
    const assetPath = path.join(workDir, asset);
    const checksumsPath = path.join(workDir, "checksums.txt");
    const signaturePath = path.join(workDir, "checksums.txt.asc");

    runner("curl", ["-fsSL", "-o", checksumsPath, `${baseUrl}/checksums.txt`]);
    runner("curl", ["-fsSL", "-o", assetPath, `${baseUrl}/${asset}`]);

    // Releases up to v0.42.0 publish checksums.txt.asc; newer releases do not.
    // Verify the signature whenever it exists and surface a warning otherwise.
    const ascResult = runner(
      "curl",
      ["-fsSL", "-o", signaturePath, `${baseUrl}/checksums.txt.asc`],
      { allowFailure: true }
    );
    const hasSignature =
      ascResult.code === 0 &&
      fs.existsSync(signaturePath) &&
      fs.statSync(signaturePath).size > 0;

    let signatureVerified = false;
    if (hasSignature) {
      const gpghome = path.join(workDir, "gnupg");
      fs.mkdirSync(gpghome, { mode: 0o700 });
      const keyPath = path.join(workDir, "iron-proxy-signing-key.asc");
      fs.writeFileSync(keyPath, IRON_PROXY_SIGNING_KEY_ARMORED, {
        mode: 0o600,
      });

      runner("gpg", [
        "--homedir",
        gpghome,
        "--batch",
        "--quiet",
        "--import",
        keyPath,
      ]);
      const verify = runner(
        "gpg",
        [
          "--homedir",
          gpghome,
          "--batch",
          "--status-fd",
          "1",
          "--verify",
          signaturePath,
          checksumsPath,
        ],
        { allowFailure: true }
      );
      const validSig = /\[GNUPG:\] VALIDSIG ([0-9A-F]{40})/.exec(verify.stdout);
      if (
        verify.code !== 0 ||
        !/\[GNUPG:\] GOODSIG /.test(verify.stdout) ||
        !validSig ||
        validSig[1].toUpperCase() !== IRON_PROXY_SIGNING_KEY_FINGERPRINT
      ) {
        throw new Error(
          `GPG verification of iron-proxy v${version} checksums.txt failed. ` +
            `Expected fingerprint ${IRON_PROXY_SIGNING_KEY_FINGERPRINT}. ` +
            `gpg output: ${(verify.stdout + verify.stderr).trim().slice(0, 500)}`
        );
      }
      signatureVerified = true;
    }

    const checksums = fs.readFileSync(checksumsPath, "utf8").split(/\r?\n/);
    let expectedSha: string | undefined;
    for (const line of checksums) {
      const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line.trim());
      if (match && match[2].trim() === asset) {
        expectedSha = match[1].toLowerCase();
        break;
      }
    }
    if (!expectedSha) {
      throw new Error(
        `No SHA-256 entry for ${asset} in the signed checksums.txt of iron-proxy v${version}.`
      );
    }
    const actualSha = runner("sha256sum", [assetPath])
      .stdout.trim()
      .split(/\s+/)[0]
      .toLowerCase();
    if (actualSha !== expectedSha) {
      throw new Error(
        `SHA-256 mismatch for ${asset}: expected ${expectedSha}, got ${actualSha}.`
      );
    }

    const extractDir = path.join(workDir, "extract");
    fs.mkdirSync(extractDir, { mode: 0o755 });
    runner("tar", ["-xzf", assetPath, "-C", extractDir]);
    const extractedBin = path.join(extractDir, "iron-proxy");
    if (!fs.existsSync(extractedBin)) {
      throw new Error(
        `iron-proxy binary not found at ${extractedBin} after extracting ${asset}.`
      );
    }
    runRoot(runner, "install", ["-m", "0755", extractedBin, IRON_PROXY_BIN]);
    return { version, signatureVerified };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export function writeProxyConfig(yamlText: string, runner: CommandRunner = run): void {
  runRoot(runner, "mkdir", ["-p", IRON_PROXY_DIR]);
  writeRootFile(runner, IRON_PROXY_CONFIG_FILE, yamlText, "0644");
}

export function writeRootFile(
  runner: CommandRunner,
  filePath: string,
  content: string,
  mode: string
): void {
  runRoot(runner, "tee", [filePath], { input: content });
  runRoot(runner, "chmod", [mode, filePath]);
}

export function generateCa(
  runner: CommandRunner = run,
  caDir: string = IRON_PROXY_CA_DIR,
  caCert: string = IRON_PROXY_CA_CERT,
  caKey: string = IRON_PROXY_CA_KEY
): void {
  runRoot(runner, "mkdir", ["-p", caDir]);
  runRoot(runner, "openssl", ["genrsa", "-out", caKey, "2048"]);
  runRoot(runner, "openssl", [
    "req",
    "-x509",
    "-new",
    "-nodes",
    "-key",
    caKey,
    "-sha256",
    "-days",
    "1",
    "-subj",
    "/CN=harden-runner-ng ephemeral CA",
    "-addext",
    "basicConstraints=critical,CA:TRUE",
    "-addext",
    "keyUsage=critical,keyCertSign",
    "-out",
    caCert,
  ]);
  runRoot(runner, "chmod", ["600", caKey]);
  runRoot(runner, "chmod", ["644", caCert]);
  runRoot(runner, "chown", ["root:root", caKey, caCert]);
}

export function installSystemCa(
  runner: CommandRunner = run,
  caCert: string = IRON_PROXY_CA_CERT,
  systemCaFile: string = SYSTEM_CA_FILE
): void {
  runRoot(runner, "install", ["-m", "0644", caCert, systemCaFile]);
  runRoot(runner, "update-ca-certificates", []);
}

/**
 * Environment variables that make common runtimes trust the ephemeral CA.
 * Returns the map so the caller can export it through @actions/core.
 */
export function caEnvironment(caCert: string = IRON_PROXY_CA_CERT): Record<string, string> {
  return {
    NODE_EXTRA_CA_CERTS: caCert,
    SSL_CERT_FILE: SYSTEM_CA_BUNDLE,
    REQUESTS_CA_BUNDLE: SYSTEM_CA_BUNDLE,
    CURL_CA_BUNDLE: SYSTEM_CA_BUNDLE,
    GIT_SSL_CAINFO: SYSTEM_CA_BUNDLE,
    UV_NATIVE_TLS: "true",
  };
}

export function buildSystemdUnit(
  bin: string = IRON_PROXY_BIN,
  config: string = IRON_PROXY_CONFIG_FILE,
  logFile: string = IRON_PROXY_LOG_FILE
): string {
  return [
    "[Unit]",
    "Description=iron-proxy egress firewall (harden-runner-ng)",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    `ExecStart=${bin} -config ${config}`,
    `StandardOutput=append:${logFile}`,
    `StandardError=append:${logFile}`,
    "Restart=no",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

function systemdAvailable(): boolean {
  return fs.existsSync("/run/systemd/system");
}

export interface StartProxyOptions {
  runner?: CommandRunner;
  logFile?: string;
  waitMs?: number;
}

/**
 * Starts iron-proxy as a systemd service when systemd is PID 1 (GitHub-hosted
 * runners), otherwise as a detached root process (containerised self-hosted
 * runners). Waits until the HTTPS listener accepts connections.
 */
export async function startProxy(
  options: StartProxyOptions = {}
): Promise<"systemd" | "background"> {
  const runner = options.runner ?? run;
  const logFile = options.logFile ?? IRON_PROXY_LOG_FILE;
  const waitMs = options.waitMs ?? 20000;

  runRoot(runner, "install", [
    "-m",
    "0644",
    "-o",
    "root",
    "-g",
    "root",
    "/dev/null",
    logFile,
  ]);

  let mode: "systemd" | "background";
  if (systemdAvailable()) {
    writeRootFile(runner, IRON_PROXY_UNIT_FILE, buildSystemdUnit(), "0644");
    runRoot(runner, "systemctl", ["daemon-reload"]);
    runRoot(runner, "systemctl", ["reset-failed", IRON_PROXY_SERVICE], {
      allowFailure: true,
    });
    runRoot(runner, "systemctl", ["enable", "--now", IRON_PROXY_SERVICE]);
    mode = "systemd";
  } else {
    runRoot(runner, "bash", [
      "-c",
      `setsid ${IRON_PROXY_BIN} -config ${IRON_PROXY_CONFIG_FILE} >> ${logFile} 2>&1 < /dev/null &`,
    ]);
    mode = "background";
  }

  const listening = await waitForPort("127.0.0.1", 443, waitMs);
  let activeOk = true;
  if (mode === "systemd") {
    const active = runner("systemctl", ["is-active", IRON_PROXY_SERVICE], {
      allowFailure: true,
    });
    activeOk = active.stdout.trim() === "active";
  }
  if (!listening || !activeOk) {
    const tail = runRoot(runner, "tail", ["-n", "40", logFile], {
      allowFailure: true,
    });
    runRoot(runner, "systemctl", ["stop", IRON_PROXY_SERVICE], {
      allowFailure: true,
    });
    throw new Error(
      `iron-proxy failed to start (${mode} mode, listening=${listening}, active=${activeOk}). ` +
        `Last log lines:\n${tail.stdout.trim() || tail.stderr.trim()}`
    );
  }
  return mode;
}

export function waitForPort(
  host: string,
  port: number,
  timeoutMs: number
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  const attempt = (): Promise<boolean> =>
    new Promise((resolve) => {
      const socket = net.connect({ host, port });
      const done = (ok: boolean) => {
        socket.removeAllListeners();
        socket.destroy();
        resolve(ok);
      };
      socket.once("connect", () => done(true));
      socket.once("error", () => done(false));
      socket.setTimeout(1000, () => done(false));
    });
  const loop = async (): Promise<boolean> => {
    if (await attempt()) return true;
    if (Date.now() >= deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, 250));
    return loop();
  };
  return loop();
}
