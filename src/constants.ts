/**
 * Shared constants for harden-runner-ng.
 *
 * Modification notice (Apache-2.0): this file is new in the
 * harden-runner-ng fork of step-security/harden-runner.
 */

export const ACTION_NAME = "harden-runner-ng";
export const LOG_PREFIX = "[harden-runner-ng]";

export const IRON_PROXY_REPO = "ironsh/iron-proxy";
export const DEFAULT_IRON_PROXY_VERSION = "0.42.0";
export const IRON_PROXY_BIN = "/usr/local/bin/iron-proxy";
export const IRON_PROXY_DIR = "/etc/iron-proxy";
export const IRON_PROXY_CONFIG_FILE = `${IRON_PROXY_DIR}/iron-proxy.yaml`;
export const IRON_PROXY_CA_DIR = `${IRON_PROXY_DIR}/ca`;
export const IRON_PROXY_CA_CERT = `${IRON_PROXY_CA_DIR}/ca.crt`;
export const IRON_PROXY_CA_KEY = `${IRON_PROXY_CA_DIR}/ca.key`;
export const IRON_PROXY_SERVICE = "iron-proxy";
export const IRON_PROXY_UNIT_FILE = `/etc/systemd/system/${IRON_PROXY_SERVICE}.service`;
export const IRON_PROXY_LOG_FILE = "/var/log/iron-proxy.log";
export const SYSTEM_CA_FILE =
  "/usr/local/share/ca-certificates/harden-runner-ng-ca.crt";
export const SYSTEM_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt";
export const RESOLV_CONF = "/etc/resolv.conf";

export const DEFAULT_POLICY_FILE = ".github/egress-firewall.yaml";
export const DEFAULT_UPSTREAM_RESOLVER = "8.8.8.8:53";

/**
 * Default allow list applied unless the policy sets `no-default-urls: true`.
 *
 * Starts from the four hosts in GitHub's native egress firewall defaults and
 * adds the runner-control-plane hosts (api.github.com, *.github.com,
 * *.githubusercontent.com, *.pkg.github.com) that the Actions runner agent
 * itself needs. Unlike GitHub's native firewall (which runs outside the runner
 * VM), harden-runner-ng runs inside the VM and must not sever the runner's own
 * connection to GitHub.
 */
export const DEFAULT_ALLOWED_HOSTS = [
  "github.com",
  "*.github.com",
  "api.github.com",
  "codeload.github.com",
  "*.githubusercontent.com",
  "*.blob.core.windows.net",
  "*.actions.githubusercontent.com",
  "*.pkg.github.com",
  "*.githubapp.com",
];

/**
 * Hosts the Actions runner agent itself needs to report step status, logs and
 * results to GitHub. These are always allowed (even with
 * `no-default-urls: true`): blocking them leaves the runner unable to finish
 * the job. `github.com` and `codeload.github.com` are deliberately NOT in this
 * list so URL-path rules on github.com (e.g. allow one org only) stay
 * enforceable; add them to `allow` when the job needs them.
 */
export const REQUIRED_RUNNER_HOSTS = [
  "api.github.com",
  "*.actions.githubusercontent.com",
  "*.githubusercontent.com",
  "*.blob.core.windows.net",
  "*.pkg.github.com",
  // GitHub-hosted runner watchdog (hosted-compute-watchdog-prod-*.githubapp.com),
  // observed as WOULDBLOCK on the amd64 pr-verify leg of hermes-docker #14.
  "*.githubapp.com",
];

/** HTTP methods treated as allowed for a URL entry without a method prefix. */
export const ALL_HTTP_METHODS = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
];
