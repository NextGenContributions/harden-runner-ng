# harden-runner-ng

A standalone, open-source **Layer-7 egress firewall for GitHub Actions**, forked
from [step-security/harden-runner](https://github.com/step-security/harden-runner)
(Apache-2.0) and powered by [iron-proxy](https://github.com/paradigmxyz/iron-proxy)
(Apache-2.0, published as `ironsh/iron-proxy`).

It runs as a three-phase Node 24 Action (`pre` / `main` / `post`), reads a
policy from `.github/egress-firewall.yaml` using the **GitHub Native Egress
Firewall schema**, and enforces it inside the runner with a TLS-inspecting
proxy, DNS interception and default-deny `iptables`/`ip6tables` rules.

- No StepSecurity agent, no SaaS account, no telemetry, no `app.stepsecurity.io` calls.
- Works on private repositories, public repositories and self-hosted Linux runners.
- Records every proxied request and renders a Markdown summary in the job summary.
- URL-path and HTTP-method rules (e.g. allow `https://github.com/my-org/*` but
  block `git push` to third-party GitHub repositories).
- Tamper resistant: revokes `sudo` and locks down Docker/containerd after setup.

## Quick start

1. Create `.github/egress-firewall.yaml` in your repository:

```yaml
mode: audit
allow:
  - api.github.com
  - registry.npmjs.org
  - "https://github.com/my-org/*"
```

2. Add the action **as the first step** of the job, with `contents: read`:

```yaml
permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: NextGenContributions/harden-runner-ng@v1
      - uses: actions/checkout@v4
      - run: npm ci && npm test
```

Roll out safely:

1. `mode: log` — record all traffic, block nothing.
2. `mode: audit` — evaluate the allow list, allow everything, flag non-matching
   requests as `WOULDBLOCK` in the job summary.
3. `mode: enforce` — block anything not matched by the allow list.

## Policy file schema (`.github/egress-firewall.yaml`)

Compatible with
[github-early-access/actions-native-egress-firewall](https://github.com/github-early-access/actions-native-egress-firewall):

| Field | Type | Meaning |
| --- | --- | --- |
| `mode` | `log` \| `audit` \| `enforce` | Required. `log` records everything; `audit` allows everything but marks non-matching requests `WOULDBLOCK`; `enforce` blocks non-matching requests. |
| `no-default-urls` | boolean (default `false`) | When `true`, the default host allow list is disabled. |
| `allow` | list of strings | Hosts, wildcards, CIDRs, URLs with paths, or `METHOD URL` entries. |
| `x-proxy` | mapping (optional) | harden-runner-ng extensions; delete this block to migrate to GitHub's native firewall. |

`allow` entries are classified as follows:

| Entry form | Example | Compiled to |
| --- | --- | --- |
| Host / wildcard | `registry.npmjs.org`, `*.example.com` | iron-proxy `domains` (all methods, all paths) |
| CIDR | `100.64.0.0/10` | iron-proxy `cidrs` |
| URL with path | `https://github.com/my-org/*` | iron-proxy rule: host + all standard methods + path prefix |
| Method + URL | `GET https://codeload.github.com/actions/*` | iron-proxy rule: host + that method + path prefix |

`x-proxy` fields:

| Field | Default | Meaning |
| --- | --- | --- |
| `tls-mode` | `mitm` | `mitm` inspects method/path with an ephemeral CA; `sni-only` inspects only the hostname (path/method rules downgrade to host rules). |
| `passthrough-hosts` | `[]` | Hostnames added to iron-proxy's `dns.passthrough` and CIDRs exempted from the default-deny firewall (e.g. Tailscale `100.64.0.0/10` or a private address range). |

Always-allowed runner infrastructure hosts (even with `no-default-urls: true`):
`api.github.com`, `*.actions.githubusercontent.com`,
`*.githubusercontent.com`, `*.blob.core.windows.net`, `*.pkg.github.com`,
`*.githubapp.com`.
The Actions runner agent needs these to report step status and logs to GitHub;
blocking them leaves the job stuck. `github.com` and `codeload.github.com` are
intentionally **not** always allowed so URL-path rules on github.com stay
enforceable.

Default allow list (applied when `no-default-urls` is not `true`):
`github.com`, `*.github.com`, `api.github.com`, `codeload.github.com`,
`*.githubusercontent.com`, `*.blob.core.windows.net`,
`*.actions.githubusercontent.com`, `*.pkg.github.com`, `*.githubapp.com`.

These extend GitHub's documented native defaults with the hosts the in-VM
runner needs. See [docs/design-deviations.md](docs/design-deviations.md).

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `policy-file` | `.github/egress-firewall.yaml` | Path to the policy file relative to the repository root. |
| `token` | `${{ github.token }}` | Token used to read the policy file via the GitHub Contents API before checkout. Needs `contents: read`. |
| `iron-proxy-version` | `0.42.0` | iron-proxy release to install. `0.42.0` is the newest release that publishes a GPG-signed `checksums.txt.asc`; newer releases fall back to checksum verification with a warning. |
| `disable-sudo` | `true` | Revoke passwordless sudo so later steps cannot alter the firewall. |
| `disable-docker` | `true` | Stop Docker/containerd and lock their sockets. |
| `show-full-paths` | `true` | Show full request paths in the job summary. |
| `upstream-resolver` | `8.8.8.8:53` | DNS resolver used by iron-proxy for its own lookups. |
| `defer-setup` | `false` | Run all setup (proxy, DNS, firewall, sudo/Docker lockdown) in the **main** step instead of the pre step. Use only when trusted setup steps must run before the firewall, e.g. `tailscale/github-action`; those steps keep sudo and normal DNS until this action's step executes. |

## Outputs

| Output | Description |
| --- | --- |
| `total-count` | Requests recorded by iron-proxy in this job. |
| `allowed-count` | Requests allowed by the policy. |
| `would-block-count` | Requests flagged `WOULDBLOCK` (audit mode). |
| `blocked-count` | Requests rejected (enforce mode). |

## How it works

```mermaid
flowchart LR
  subgraph Runner VM
    J["Job steps (runner user)"] -->|DNS query| D["iron-proxy DNS :53"]
    D -->|answers 127.0.0.1| J
    J -->|HTTP :80 / HTTPS :443| P["iron-proxy (root)"]
    P -->|allowlist transform| P
    F["iptables / ip6tables<br/>OUTPUT: lo + root + ESTABLISHED + passthrough CIDRs ACCEPT, rest REJECT"] -.-> J
  end
  P -->|allowed requests only| I[Internet]
```

**Pre step** (`dist/pre/index.js`):

1. Loads the policy: local file if present, otherwise the GitHub Contents API at
   `GITHUB_SHA` (fail-closed with an actionable error if missing or if
   `contents: read` is missing).
2. Validates and compiles the policy into `/etc/iron-proxy/iron-proxy.yaml`.
3. Generates an ephemeral CA, installs it system-wide and exports
   `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
   `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` (mitm mode only).
4. Downloads iron-proxy from GitHub Releases, verifies `checksums.txt` against
   the maintainer GPG key (`7969C7E131F29652C601752C64D88022DBC645D1`), verifies
   the tarball SHA-256 and installs the binary.
5. Stops `systemd-resolved` and points `/etc/resolv.conf` at `127.0.0.1`.
6. Starts iron-proxy as a systemd service (or a detached root process when
   systemd is unavailable) and waits for the HTTPS listener.
7. Applies default-deny `iptables`/`ip6tables` OUTPUT rules and verifies them.
8. Saves state for the main and post steps.

**Main step** (`dist/index.js`): verifies iron-proxy is running, logs the active
mode and policy summary, then — at this action's position in the job — revokes
sudo and locks down Docker/containerd sockets when requested. Doing the lockdown
in the main step (not the pre step) lets a setup action placed earlier in the job,
such as `tailscale/github-action`, use sudo before it is revoked.

**Post step** (`dist/post/index.js`): always runs; parses
`/var/log/iron-proxy.log`, sets the counts outputs and writes the Markdown
summary table (Host / Requests / Allowed / WOULDBLOCK / Blocked plus request
detail) to the job summary.

## Security model and limitations

- iron-proxy runs as `root` so it can bind `:53`, `:80`, `:443` and open
  upstream connections. The runner user cannot signal it after `disable-sudo`.
- Egress from non-root processes is default-deny except loopback. That blocks
  direct-IP requests, SSH (port 22), direct DNS and non-HTTP protocols.
- IPv6 is locked down with `ip6tables` too.
- The ephemeral CA and `iron-proxy` stay running until the runner is
  destroyed. Do not use this on long-lived persistent self-hosted runners
  without cleaning up the firewall, DNS settings and service yourself.
- `tls-mode: sni-only` cannot inspect paths or methods.
- If `disable-sudo: true`, run `tailscale/github-action` (or any other action
  needing sudo) **before** this action in the job's step list **and set
  `defer-setup: true`**. Without `defer-setup`, the pre step runs before every
  job step, replacing DNS and applying the default-deny firewall first — so
  Tailscale cannot reach its control plane. With `defer-setup: true`, the
  action sets everything up in its main step, before checkout/build.
  With Docker disabled, point Docker at a remote daemon — for example an mTLS
  Docker context exported via `DOCKER_CONTEXT` — and let
  `docker/setup-buildx-action` create its `docker-container` builder there.
- Linux only (`x64` / `arm64`). macOS and Windows runners are not supported.

## Development

```bash
npm ci
npm run lint
npm test
npm run build   # regenerates dist/, dist/pre/, dist/post/
```

`dist/` is committed because GitHub Actions executes the bundled files. Do not
edit `dist/` directly.

## License

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
