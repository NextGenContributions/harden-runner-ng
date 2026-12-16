import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  buildSystemdUnit,
  caEnvironment,
  installIronProxy,
  writeProxyConfig,
} from "./proxy-setup";
import { CommandRunner, RunResult } from "./shell";

function fakeRunner(): { runner: CommandRunner; calls: string[] } {
  const calls: string[] = [];
  const runner: CommandRunner = (command, args) => {
    const full = [command, ...args].join(" ");
    calls.push(full);
    const result: RunResult = {
      command,
      args,
      stdout: "",
      stderr: "",
      code: 0,
    };
    return result;
  };
  return { runner, calls };
}

describe("buildSystemdUnit", () => {
  it("starts iron-proxy and appends logs to the log file", () => {
    const unit = buildSystemdUnit();
    expect(unit).toContain("ExecStart=/usr/local/bin/iron-proxy -config /etc/iron-proxy/iron-proxy.yaml");
    expect(unit).toContain("StandardOutput=append:/var/log/iron-proxy.log");
    expect(unit).toContain("StandardError=append:/var/log/iron-proxy.log");
    expect(unit).toContain("Restart=no");
    expect(unit).toContain("WantedBy=multi-user.target");
  });
});

describe("caEnvironment", () => {
  it("exports the CA to Node, Python, curl and Git", () => {
    const env = caEnvironment();
    expect(env.NODE_EXTRA_CA_CERTS).toBe("/etc/iron-proxy/ca/ca.crt");
    expect(env.SSL_CERT_FILE).toBe("/etc/ssl/certs/ca-certificates.crt");
    expect(env.REQUESTS_CA_BUNDLE).toBe("/etc/ssl/certs/ca-certificates.crt");
    expect(env.CURL_CA_BUNDLE).toBe("/etc/ssl/certs/ca-certificates.crt");
    expect(env.GIT_SSL_CAINFO).toBe("/etc/ssl/certs/ca-certificates.crt");
  });
});

describe("writeProxyConfig", () => {
  it("creates the config directory and writes the YAML via tee", () => {
    const { runner, calls } = fakeRunner();
    writeProxyConfig("dns:\n  listen: ':53'\n", runner);
    expect(calls[0]).toBe("sudo mkdir -p /etc/iron-proxy");
    expect(calls.some((c) => c === "sudo tee /etc/iron-proxy/iron-proxy.yaml")).toBe(
      true
    );
    expect(calls).toContain("sudo chmod 0644 /etc/iron-proxy/iron-proxy.yaml");
  });
});

describe("installIronProxy version validation", () => {
  it("rejects invalid version strings", () => {
    const { runner } = fakeRunner();
    expect(() => installIronProxy({ version: "latest", runner })).toThrow(
      /Invalid iron-proxy version/
    );
  });

  it("rejects mismatched checksums", () => {
    void os;
    void path;
    const runner: CommandRunner = (command, args) => {
      if (command === "curl") {
        const out = args[args.indexOf("-o") + 1] as string;
        if (out.endsWith("checksums.txt")) {
          fs.writeFileSync(
            out,
            "a".repeat(64) + "  iron-proxy_0.64.0_linux_amd64.tar.gz\n"
          );
        } else if (out.endsWith(".tar.gz")) {
          fs.writeFileSync(out, "not-the-real-tarball");
        } else {
          fs.writeFileSync(out, "signature");
        }
      }
      if (command === "gpg" && args.includes("--verify")) {
        return {
          command,
          args,
          stdout: `[GNUPG:] GOODSIG ABCDEF\n[GNUPG:] VALIDSIG 7969C7E131F29652C601752C64D88022DBC645D1 2026-04-06\n`,
          stderr: "",
          code: 0,
        };
      }
      if (command === "sha256sum") {
        return {
          command,
          args,
          stdout: `${"b".repeat(64)}  ${args[0]}\n`,
          stderr: "",
          code: 0,
        };
      }
      return { command, args, stdout: "", stderr: "", code: 0 } as RunResult;
    };
    expect(() => installIronProxy({ version: "0.64.0", runner })).toThrow(
      /SHA-256 mismatch/
    );
    void fs;
  });
});
