/**
 * Loads .github/egress-firewall.yaml before actions/checkout has run.
 *
 * Primary path: GitHub Contents API at the workflow's commit SHA (needs
 * `contents: read` on GITHUB_TOKEN). Fallback: the file on local disk, for
 * workflows that place the action after actions/checkout.
 *
 * Modification notice (Apache-2.0): new file in the harden-runner-ng fork.
 */

import * as fs from "fs";
import * as path from "path";

export class PolicyLoadError extends Error {}

export interface LoadPolicyOptions {
  policyFile: string;
  workspace: string;
  repository: string;
  sha: string;
  token: string;
  fetchImpl?: typeof fetch;
}

export interface LoadedPolicySource {
  content: string;
  source: "disk" | "api";
  location: string;
}

export async function loadPolicySource(
  opts: LoadPolicyOptions
): Promise<LoadedPolicySource> {
  const workspace = opts.workspace || process.cwd();
  const diskPath = path.resolve(workspace, opts.policyFile);
  if (fs.existsSync(diskPath)) {
    return {
      content: fs.readFileSync(diskPath, "utf8"),
      source: "disk",
      location: diskPath,
    };
  }

  if (!opts.repository) {
    throw new PolicyLoadError(
      `Policy file '${opts.policyFile}' was not found at ${diskPath} and ` +
        "GITHUB_REPOSITORY is not set, so it cannot be fetched from the GitHub API."
    );
  }
  const [owner, repo] = opts.repository.split("/");
  if (!owner || !repo) {
    throw new PolicyLoadError(
      `GITHUB_REPOSITORY='${opts.repository}' is not in the expected 'owner/repo' form.`
    );
  }
  if (!opts.sha) {
    throw new PolicyLoadError(
      "GITHUB_SHA is not set, so the policy file cannot be fetched at the workflow ref."
    );
  }

  const encodedPath = opts.policyFile
    .split("/")
    .filter((segment) => segment.length > 0)
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  const url =
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}` +
    `/contents/${encodedPath}?ref=${encodeURIComponent(opts.sha)}`;

  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "harden-runner-ng",
  };
  if (opts.token) {
    headers.Authorization = `Bearer ${opts.token}`;
  }

  const fetchImpl = opts.fetchImpl ?? fetch;
  let response: Response;
  try {
    response = await fetchImpl(url, { headers });
  } catch (err) {
    throw new PolicyLoadError(
      `Failed to reach the GitHub Contents API for '${opts.policyFile}': ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }

  if (!response.ok) {
    const body = await response.text().catch(() => "");
    const hint =
      response.status === 404
        ? " Check that the policy file is committed at the workflow ref, that its " +
          "path and case match exactly, and that the job grants `permissions: contents: read` " +
          "(without it GitHub returns 404 even when the file exists)."
        : "";
    throw new PolicyLoadError(
      `Could not fetch policy file '${opts.policyFile}' from ${opts.repository}@${opts.sha} ` +
        `(HTTP ${response.status}).${hint}${body ? ` Response: ${body.slice(0, 300)}` : ""}`
    );
  }

  const payload = (await response.json()) as {
    type?: string;
    encoding?: string;
    content?: string;
    path?: string;
  };
  if (payload.type && payload.type !== "file") {
    throw new PolicyLoadError(
      `'${opts.policyFile}' resolved to a '${payload.type}' in the repository, not a file.`
    );
  }
  if (typeof payload.content !== "string") {
    throw new PolicyLoadError(
      `GitHub Contents API returned no content for '${opts.policyFile}'.`
    );
  }
  const content =
    payload.encoding === "base64" || payload.encoding === undefined
      ? Buffer.from(payload.content, "base64").toString("utf8")
      : payload.content;

  return {
    content,
    source: "api",
    location: `github://${opts.repository}/${opts.policyFile}@${opts.sha}`,
  };
}
