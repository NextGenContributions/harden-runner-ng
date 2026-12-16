# Architecture & Implementation Plan: Standalone L7 Egress Firewall (Harden-Runner Fork + Iron-Proxy)

## 1. Executive Summary & Goals

This document specifies the architecture and step-by-step implementation plan to fork `step-security/harden-runner` (Apache-2.0) and transform it into a **100% standalone, open-source, Layer 7 TLS-inspecting egress firewall** for GitHub Actions.

### Core Objectives
1. **GitHub Native Egress Firewall Schema Compatibility:** Read policy from `.github/egress-firewall.yaml` using the exact schema of `github-early-access/actions-native-egress-firewall` (`mode`, `no-default-urls`, `allow`) so repositories can migrate to GitHub's native firewall with a minimal diff once it reaches General Availability (GA).
2. **True Layer 7 URL-Path & Method Inspection:** Replace StepSecurity's closed-source/SaaS-gated agent with `iron-proxy` (from `ironsh/iron-proxy-action`, MIT license) to enforce URL-path and HTTP-method rules (e.g., allowing `https://github.com/my-org/*` while blocking `git push` to third-party GitHub repositories).
3. **Private Repository & Standalone Support:** Remove all StepSecurity backend API calls (`agent.api.stepsecurity.io`), tenant/subscription checks, and SaaS telemetry dependencies so the Action works identically on **private repositories**, public repositories, and self-hosted Linux runners.
4. **Tamper-Resistant Lifecycle:** Retain `harden-runner`'s 3-phase Node.js/TypeScript Action lifecycle (`pre`, `main`, `post`) so the firewall initializes *before* untrusted code runs, revokes `sudo` and Docker access, and automatically renders a Markdown job summary in the `post` phase even if the job fails.

---

## 2. Licensing & Rebranding Requirements

Before publishing or distributing the fork:
- **Apache-2.0 (`step-security/harden-runner`):** Retain the original `LICENSE` file, copyright notices, and `NOTICE` file (if present). Add a modification notice at the top of every modified file.
- **MIT (`ironsh/iron-proxy-action`):** Include `ironsh/iron-proxy-action`'s MIT license text in a `THIRD_PARTY_LICENSES.md` file when porting its `iptables`, CA setup, or summary-parsing logic.
- **Trademark Compliance:** Rebrand the repository, `action.yml` name, and log prefixes (e.g., `egress-guard-action`). Remove all "StepSecurity" and "Harden-Runner" branding, logos, and `app.stepsecurity.io` links.

---

## 3. Target Architecture

### 3.1 Three-Phase Action Lifecycle (Inherited from `harden-runner`)

| Phase | Entrypoint | Compiled Bundle | Responsibilities |
| :--- | :--- | :--- | :--- |
| **`pre`** | `src/setup.ts` | `dist/pre/index.js` | 1. Fetch/read `.github/egress-firewall.yaml` (via GitHub API using `GITHUB_TOKEN` or local disk).<br>2. Translate policy into `iron-proxy` config (`/etc/iron-proxy/rules.yaml`).<br>3. Download & verify `iron-proxy` binary.<br>4. Generate ephemeral Root CA & inject into OS + runtime trust stores (`mitm` mode).<br>5. Start `iron-proxy` as a dedicated unprivileged user (`ironproxy`) via `systemd`.<br>6. Configure `iptables` + DNS redirection.<br>7. Revoke `sudo` and Docker/containerd access (unless disabled by input). |
| **`main`** | `src/index.ts` | `dist/index.js` | Verify `iron-proxy` daemon health and log active mode (`log`, `audit`, `enforce`) + policy summary. |
| **`post`** | `src/cleanup.ts` | `dist/post/index.js` | Runs automatically (`if: always()`). Reads `/var/log/iron-proxy.log`, classifies allowed vs. `WOULDBLOCK` / `BLOCKED` requests, uploads the raw JSONL/log as a workflow artifact (optional), and writes a structured Markdown table to `$GITHUB_STEP_SUMMARY`. |

### 3.2 Solving the Bootstrap Paradox (Reading `.github/egress-firewall.yaml` Before `actions/checkout`)
Because the `pre` phase runs *before* `actions/checkout`, `.github/egress-firewall.yaml` is not yet on disk:
- **Primary discovery (matches GitHub Native Firewall):** If `$GITHUB_WORKSPACE/.github/egress-firewall.yaml` does not exist yet, fetch it via the GitHub REST API using `GITHUB_TOKEN` (`contents: read`):
  `GET https://api.github.com/repos/{owner}/{repo}/contents/.github/egress-firewall.yaml?ref={GITHUB_SHA}`
- **Fallback discovery:** If the file already exists on disk (e.g., Action placed after `actions/checkout`), read it directly from disk.
- **Fail-closed behavior:** If the file cannot be found or `contents: read` is missing, **fail the job immediately with a clear error** (improving on GitHub's Technical Preview, which silently skips enforcement).

---

## 4. Unified Configuration Schema (`.github/egress-firewall.yaml`)

The policy file lives at `.github/egress-firewall.yaml` (case-sensitive, repo root `.github/`).

### 4.1 Schema Definition

```yaml
# Exact GitHub Native Egress Firewall fields:
mode: audit                # Required: 'log' | 'audit' | 'enforce'
no-default-urls: true      # Optional (default: false). Disables default GitHub allowlist.

allow:
  # 1. Plain hostnames & wildcards -> compiled to iron-proxy `domains:`
  - "*.actions.githubusercontent.com"
  - "*.blob.core.windows.net"
  - objects.githubusercontent.com
  - release-assets.githubusercontent.com
  - registry.npmjs.org

  # 2. Full URLs with paths -> compiled to iron-proxy L7 `rules:` (MITM)
  #    Matches GET/POST/etc. on the specified path prefix
  - "https://github.com/my-org/*"
  - "https://api.github.com/repos/my-org/*"
  - "https://codeload.github.com/my-org/*"

  # 3. Optional HTTP method prefix -> compiled to iron-proxy L7 `rules:` with `methods:`
  - "GET https://github.com/actions/*"
  - "GET https://codeload.github.com/actions/*"

  # 4. CIDR blocks -> compiled to iron-proxy `cidrs:` (e.g., Tailscale CGNAT)
  - "100.64.0.0/10"

# Optional extension block (easily deleted when migrating to GitHub Native GA):
x-proxy:
  tls-mode: mitm           # 'mitm' (default) | 'sni-only'
  passthrough-hosts:       # Hosts/CIDRs that bypass TLS MITM (e.g., mTLS BuildKit or pinned certs)
    - "100.64.0.0/10"
    - "controlplane.tailscale.com"
```

### 4.2 Policy Compiler (`src/policy-compiler.ts`)

Implement a deterministic translator from `.github/egress-firewall.yaml` to `iron-proxy`'s native YAML format:

1. **Mode Mapping:**
   - `mode: log` -> `iron-proxy` with `--warn` (and `domains: ["*"]` or log-all flag so nothing is flagged as denied, only recorded).
   - `mode: audit` -> `iron-proxy` with `--warn` (evaluates rules, allows traffic, logs `WOULDBLOCK` for non-matching requests).
   - `mode: enforce` -> `iron-proxy` with `--warn=false` (actively blocks non-matching requests).
2. **Default URLs (`no-default-urls: false`):**
   When `no-default-urls` is omitted or `false`, automatically prepend GitHub's documented default hosts:
   - `github.com`
   - `codeload.github.com`
   - `*.blob.core.windows.net`
   - `*.actions.githubusercontent.com`
3. **`allow:` Entry Parser:**
   For each entry in `allow`:
   - **CIDR regex** (`^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$`): Push to `cidrs[]`.
   - **Method + URL** (`^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+https?://([^/]+)(/.*)$`): Push to `rules[]` as `{ domain, methods: [method], paths: [path] }`.
   - **URL with path** (`^https?://([^/]+)(/.*)$`): Push to `rules[]` as `{ domain, methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], paths: [path] }`.
   - **Plain host / wildcard** (`^(\*\.)?[a-zA-Z0-9.-]+$`): Push to `domains[]`.
   - Reject malformed entries with a clear validation error.

---

## 5. Network, TLS & Privilege Lockdown Design

Port the battle-tested Linux networking setup from `ironsh/iron-proxy-action` into TypeScript modules executed during `src/setup.ts`:

### 5.1 Dedicated Proxy User & Ephemeral CA (`src/proxy-setup.ts`)
1. Create system user `ironproxy` (`useradd --system --no-create-home --shell /usr/sbin/nologin ironproxy`).
2. Download pinned `iron-proxy` release binary (default `v0.16.0` or latest verified release) and **verify its SHA-256 checksum** against a hardcoded map in `src/constants.ts`.
3. In `mitm` mode:
   - Generate an ephemeral CA keypair in `/etc/iron-proxy/ca/` owned by `ironproxy:ironproxy` (`chmod 600` on `ca.key`, `chmod 644` on `ca.crt`).
   - Copy `ca.crt` to `/usr/local/share/ca-certificates/iron-proxy-ca.crt` and run `update-ca-certificates`.
   - Export runtime CA environment variables via `core.exportVariable()` so Node, Python, Go, Rust, curl, and Git trust the ephemeral CA:
     - `NODE_EXTRA_CA_CERTS=/etc/iron-proxy/ca/ca.crt`
     - `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`
     - `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`
     - `CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`
     - `GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt`

### 5.2 Transparent `iptables` & DNS Redirection (`src/firewall-setup.ts`)
1. Start `iron-proxy` as a `systemd` service (`User=ironproxy`) listening on local transparent HTTP/HTTPS ports and local DNS port (e.g., `127.0.0.1:5353`), logging JSONL to `/var/log/iron-proxy.log`.
2. Stop/reconfigure `systemd-resolved` and point `/etc/resolv.conf` to `iron-proxy`'s local DNS listener (with upstream resolver configurable, default `8.8.8.8:53` or runner's original upstream).
3. Apply `iptables` rules in `nat` and `filter` tables:
   - **Exempt `ironproxy` UID:** `-m owner --uid-owner ironproxy -j RETURN` / `ACCEPT` so the proxy itself can reach upstream servers.
   - **Exempt loopback:** `-o lo -j ACCEPT`.
   - **Exempt Tailscale / Passthrough CIDRs (if configured):** Before redirecting port 443 or dropping non-HTTP TCP, allow direct traffic to `x-proxy.passthrough-hosts` CIDRs (e.g., `100.64.0.0/10` for Tailscale WireGuard/BuildKit mTLS).
   - **Redirect HTTP/HTTPS:** Redirect outbound TCP `80` and `443` from all other UIDs to `iron-proxy`'s transparent listener ports.
   - **Block bypass channels:** Drop direct outbound TCP port `22` (prevents `git push` over SSH bypassing HTTP/S rules), drop direct UDP/TCP port `53` not destined for the local proxy (prevents DNS tunneling), and default-drop all other outbound TCP/UDP in `enforce` mode.

### 5.3 Tamper Resistance (`src/privilege-lockdown.ts`)
- **`disable-sudo: true` (default):** Remove `runner` from `/etc/sudoers.d/` and revoke passwordless sudo.
- **`disable-docker: true` (default):** Stop `docker.service`, `docker.socket`, and `containerd.service`, remove `runner` from the `docker` group, and `chmod 000 /var/run/docker.sock` (prevents CVE-2025-32955 container-escape sudo restoration).
- **Important for Tailscale users:** Document that `tailscale/github-action` must run *before* this Action if `disable-sudo: true` is enabled, and `docker/setup-buildx-action` must use `standalone: true` + `driver: remote`.

---

## 6. Repository Refactoring Plan (File-by-File)

### 6.1 Files to Remove from the `step-security/harden-runner` Fork
- Remove all StepSecurity SaaS / Enterprise / Secure Registry modules:
  - `src/policy-utils.ts` (StepSecurity remote policy store)
  - `src/secure-registry.ts` (or any Secure Registry config helpers)
  - Any references to `STEPSECURITY_API_URL`, `agent.api.stepsecurity.io`, `app.stepsecurity.io`, `use-policy-store`, `api-key`, `customer`, `server-name`, and closed-source agent download URLs.
  - Windows/macOS Enterprise agent download logic (focus cleanly on Linux `ubuntu-latest` / `ubuntu-24.04` first).

### 6.2 Files to Create / Refactor

| File | Action | Purpose |
| :--- | :--- | :--- |
| `action.yml` | **Rewrite** | Define clean inputs: `policy-file` (default `.github/egress-firewall.yaml`), `token` (default `${{ github.token }}`), `iron-proxy-version`, `disable-sudo` (default `true`), `disable-docker` (default `true`), `show-full-paths` (default `true`), `upstream-resolver`. Keep `runs.using: node24` (or `node20`), `pre: dist/pre/index.js`, `main: dist/index.js`, `post: dist/post/index.js`. |
| `src/interfaces.ts` | **Rewrite** | TypeScript interfaces for `EgressFirewallPolicy` (GitHub schema), `IronProxyConfig`, and `TrafficSummaryEntry`. |
| `src/policy-loader.ts` | **Create** | Loads `.github/egress-firewall.yaml` from local workspace or GitHub Contents API (`@octokit/rest` / native `fetch` with `GITHUB_TOKEN`). |
| `src/policy-compiler.ts` | **Create** | Validates GitHub schema and compiles `mode`, `no-default-urls`, `allow`, and `x-proxy` into `iron-proxy` YAML config. |
| `src/proxy-setup.ts` | **Create** | Downloads `iron-proxy` binary with SHA-256 verification, creates `ironproxy` user, generates ephemeral CA, installs CA into OS + runtime env vars, writes `systemd` unit, starts service. |
| `src/firewall-setup.ts` | **Create** | Configures `/etc/resolv.conf` and `iptables` transparent redirection + SSH/DNS bypass blocking + passthrough CIDR exemptions. |
| `src/privilege-lockdown.ts` | **Create** | Revokes `sudo` and locks down Docker/containerd sockets cleanly. |
| `src/setup.ts` | **Refactor** | Orchestrates `policy-loader` -> `policy-compiler` -> `proxy-setup` -> `firewall-setup` -> `privilege-lockdown`. Saves state via `core.saveState()` for the `post` phase. |
| `src/index.ts` | **Refactor** | Health-checks `iron-proxy` service and prints active policy mode to logs. |
| `src/cleanup.ts` | **Refactor** | Parses `/var/log/iron-proxy.log`, aggregates allowed/would-block/blocked requests by domain + method + path, and writes a Markdown summary table to `core.summary`. |
| `test/policy-compiler.test.ts` | **Create** | Jest unit tests covering `log`/`audit`/`enforce`, `no-default-urls`, host wildcards, URL paths, HTTP methods, CIDRs, and invalid syntax rejection. |

---

## 7. Verification & Testing Matrix

The implementing agent must add a CI workflow (`.github/workflows/e2e-test.yml`) that verifies all five scenarios on `ubuntu-24.04`:

1. **Private Repo / Standalone Test:** Verify zero outbound calls to `stepsecurity.io` and successful policy load via `GITHUB_TOKEN`.
2. **L7 Path Exfiltration Test (`enforce` mode):**
   - Policy: `no-default-urls: true`, allow `https://github.com/${{ github.repository_owner }}/*`.
   - Assert `git ls-remote https://github.com/${{ github.repository }}.git HEAD` **succeeds**.
   - Assert `git ls-remote https://github.com/octocat/Hello-World.git HEAD` **fails** (blocked by L7 proxy).
   - Assert `curl -s https://gist.github.com` **fails**.
3. **Audit Mode Test (`audit` mode):**
   - Assert `git ls-remote https://github.com/octocat/Hello-World.git HEAD` **succeeds**, and `$GITHUB_STEP_SUMMARY` flags it as `WOULDBLOCK`.
4. **Tamper Resistance Test:**
   - Assert `sudo id` fails.
   - Assert `docker ps` fails.
   - Assert `iptables -L` fails as `runner`.
5. **Bypass Channel Test:**
   - Assert direct IP `curl https://1.1.1.1` fails.
   - Assert SSH `nc -zv -w 3 github.com 22` fails.

---

## 8. Migration Path to GitHub Native Egress Firewall (GA)

Once GitHub Native Egress Firewall reaches GA with full URL-path filtering:
1. Keep `.github/egress-firewall.yaml` untouched (remove the optional `x-proxy:` block if used).
2. In `.github/workflows/*.yml`:
   - Change `runs-on: ubuntu-latest` -> `runs-on: ubuntu-24.04-firewall` (or GA label).
   - Delete the forked Action step from `steps:`.
   - Keep `permissions: contents: read`.
