#!/usr/bin/env node
/**
 * Open or update the ONE pull request that carries the weekly scanner bumps.
 *
 *   node scripts/upstream-bump-pr.mjs upstream-bumps.json
 *
 * The manifest is what `scripts/upstream-watch.mjs --apply` wrote: the files it changed in the
 * working tree, the title and the body. This script commits exactly those files on top of the
 * commit they were applied to (`BASE_SHA`), points the fixed branch `upstream/scanner-bumps` at
 * that commit, and opens the pull request or updates the open one. The branch is rebuilt from
 * `main` on every run, so it never conflicts; nobody else pushes to it. With nothing to bump, an
 * open pull request is closed: `main` has caught up.
 *
 * It runs with a GitHub App token, minted here (scripts/github-app-token.mjs) and never printed: a
 * pull request opened with the workflow's GITHUB_TOKEN would not start CI. The token asks for this
 * repository only, and for contents, pull requests and workflows write: the semgrep and guarddog
 * pins live in .github/workflows/security.yml, and GitHub refuses a commit that changes a workflow
 * without the workflows permission. Nothing here merges or enables auto-merge; the owner merges.
 *
 * Env: UPSTREAM_BUMP_APP_ID, UPSTREAM_BUMP_APP_PRIVATE_KEY (PEM), GITHUB_REPOSITORY (owner/name),
 * BASE_SHA (the `main` commit the bumps were applied to).
 */
import { appendFileSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { installationToken } from "./github-app-token.mjs";

const API = "https://api.github.com";
export const BRANCH = "upstream/scanner-bumps";
export const BASE = "main";
export const UPSTREAM_BUMP = Object.freeze({
  idVar: "UPSTREAM_BUMP_APP_ID",
  keyVar: "UPSTREAM_BUMP_APP_PRIVATE_KEY",
  permissions: Object.freeze({ contents: "write", pull_requests: "write", workflows: "write" }),
});

/** A repository-relative POSIX path with no `..`, `.` or empty segment. */
const SAFE_PATH = /^(?!.*(?:^|\/)\.{1,2}(?:\/|$))[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;

/** The manifest's files, checked: each one a plain repository-relative path. */
export function manifestFiles(manifest) {
  const files = Array.isArray(manifest?.files) ? manifest.files : [];
  for (const path of files) {
    if (typeof path !== "string" || !SAFE_PATH.test(path))
      throw new Error(`refusing manifest path ${JSON.stringify(path)}`);
  }
  return files;
}

/** A small REST client: GET of a missing resource is null, any other failure throws. */
export function client(token, fetchImpl = fetch) {
  return async (method, path, body) => {
    const response = await fetchImpl(`${API}${path}`, {
      method,
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (method === "GET" && response.status === 404) return null;
    const json = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(`${method} ${path}: HTTP ${response.status}`);
    return json;
  };
}

/** The open bump pull request, if there is one. */
async function openPull(api, repo) {
  const [owner] = repo.split("/");
  const head = encodeURIComponent(`${owner}:${BRANCH}`);
  const list = await api("GET", `/repos/${repo}/pulls?state=open&base=${BASE}&head=${head}`);
  return Array.isArray(list) ? list[0] : undefined;
}

/** Commit `files` on top of `baseSha` and point the branch at it, unless it already holds them. */
async function pushBranch(api, repo, baseSha, files, message) {
  const base = await api("GET", `/repos/${repo}/git/commits/${baseSha}`);
  if (!base) throw new Error(`base commit ${baseSha} not found`);
  const tree = await api("POST", `/repos/${repo}/git/trees`, {
    base_tree: base.tree.sha,
    tree: files.map(({ path, content }) => ({ path, mode: "100644", type: "blob", content })),
  });
  const ref = await api("GET", `/repos/${repo}/git/ref/heads/${BRANCH}`);
  const head = ref ? await api("GET", `/repos/${repo}/git/commits/${ref.object.sha}`) : null;
  if (head?.tree?.sha === tree.sha && head?.parents?.[0]?.sha === baseSha) return false;
  const commit = await api("POST", `/repos/${repo}/git/commits`, {
    message,
    tree: tree.sha,
    parents: [baseSha],
  });
  if (ref) {
    await api("PATCH", `/repos/${repo}/git/refs/heads/${BRANCH}`, { sha: commit.sha, force: true });
  } else {
    await api("POST", `/repos/${repo}/git/refs`, { ref: `refs/heads/${BRANCH}`, sha: commit.sha });
  }
  return true;
}

/**
 * Bring the branch and the pull request in line with this run. `files` is `[{ path, content }]`;
 * empty means nothing to bump. Returns what was done, for the job summary.
 */
export async function publish(api, { repo, baseSha, files, title, body }) {
  const open = await openPull(api, repo);
  if (files.length === 0) {
    if (!open) return { action: "none" };
    await api("POST", `/repos/${repo}/issues/${open.number}/comments`, {
      body: "Closed by the weekly upstream watch: `main` already pins every cooled scanner version.",
    });
    await api("PATCH", `/repos/${repo}/pulls/${open.number}`, { state: "closed" });
    return { action: "closed", number: open.number };
  }
  const pushed = await pushBranch(api, repo, baseSha, files, `${title}\n\n${body}`);
  if (open) {
    await api("PATCH", `/repos/${repo}/pulls/${open.number}`, { title, body });
    return { action: pushed ? "updated" : "unchanged", number: open.number };
  }
  const pull = await api("POST", `/repos/${repo}/pulls`, { title, head: BRANCH, base: BASE, body });
  return { action: "opened", number: pull.number };
}

async function main(manifestPath) {
  if (!manifestPath) throw new Error("usage: upstream-bump-pr.mjs <manifest>");
  const repo = process.env.GITHUB_REPOSITORY ?? "";
  const baseSha = process.env.BASE_SHA ?? "";
  if (!/^[0-9a-f]{40}$/.test(baseSha)) throw new Error("BASE_SHA must be a full commit id");
  const manifest = JSON.parse(readFileSync(resolve(manifestPath), "utf8"));
  const root = join(import.meta.dirname, "..");
  const files = manifestFiles(manifest).map((path) => ({
    path,
    content: readFileSync(join(root, ...path.split("/")), "utf8"),
  }));
  const token = await installationToken(process.env, UPSTREAM_BUMP);
  const result = await publish(client(token), {
    repo,
    baseSha,
    files,
    title: String(manifest.title ?? "chore(security): scanner bumps from the upstream watch"),
    body: String(manifest.body ?? ""),
  });
  const line = result.number
    ? `Scanner-bump pull request #${result.number}: ${result.action}.`
    : "No scanner bump this week and no open bump pull request.";
  console.log(line);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${line}\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main(process.argv[2]).catch((err) => {
    console.error(`upstream-bump-pr: ${err.message}`);
    process.exit(1);
  });
}
