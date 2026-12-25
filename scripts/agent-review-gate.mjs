#!/usr/bin/env node
/**
 * Deterministic review gate for pull requests (step A). No model, no judgement of the change.
 *
 * When every check on a pull request's head commit has finished, the reviewer GitHub App:
 *   - APPROVES that exact commit when every check passed, no file is in a protected class
 *     (.github/kit-protected-paths.json, read from the default branch), no changed module is
 *     imported by WIDE_IMPORTERS or more modules (src/review-protected-paths-wide.ts), and the
 *     change is under MAX_CHANGED_LINES;
 *   - otherwise comments once on that commit with the reason, and approves nothing.
 *   It also approves nothing while a check the default branch requires (its branch rules, with
 *   MAIN_CHECKS as the floor) has failed on its head: a change merged onto a broken main stacks on
 *   the breakage (kit-research prs-doubled-every-45-days-vs-kit: 30 of 31 red merges in 90 days had
 *   green PR checks, a median 7 commits behind main). The one exception is a repair: a commit whose
 *   checks are all green, that is not behind main, and on which each check red on main succeeded is
 *   what main becomes after the merge, so it is approved like any other (`repairsMain`; #1645, #1654
 *   and #1658 waited for a person only because main was red). With `[review] max_behind = N` in the default
 *   branch's .kit.toml, it approves nothing whose head is more than N commits behind main.
 * Either way the comment lists new constants no reader can check (src/review-unreadable-constants.ts);
 * that changes no decision.
 * The approval says what it is: the gates passed. It is not a review of the code's intent.
 *
 *   node scripts/agent-review-gate.mjs ready <sha>   → prints ready=true|false (no App token)
 *   node scripts/agent-review-gate.mjs decide <sha>  → approves or comments, as above
 *
 * Reads use GITHUB_TOKEN (the workflow's own, read-only); writes use the App's narrowed token.
 * Every failure to read or decide throws, and a throw approves nothing (fail-closed).
 */
import { createHash } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { installationToken } from "./github-app-token.mjs";
import { runModelReview, withModelVerdict } from "./agent-model-review.mjs";

const API = "https://api.github.com";
export const MAX_CHANGED_LINES = 1500;
const OK = new Set(["success", "skipped", "neutral"]);
const MARK = "<!-- kit-review-gate -->";

/** The newest run per check name: a re-run replaces the earlier result. Pure. */
export function latestChecks(runs) {
  const latest = new Map();
  for (const run of runs) {
    const prev = latest.get(run.name);
    if (!prev || String(run.started_at ?? "") >= String(prev.started_at ?? ""))
      latest.set(run.name, run);
  }
  return [...latest.values()];
}

/** pending while any check runs; failed lists the checks that did not pass. Pure. */
export function checksState(runs) {
  const latest = latestChecks(runs);
  if (latest.length === 0) return { state: "pending", failed: [], passed: [], total: 0 };
  if (latest.some((r) => r.status !== "completed"))
    return { state: "pending", failed: [], passed: [], total: latest.length };
  const failed = latest
    .filter((r) => !OK.has(r.conclusion))
    .map((r) => r.name)
    .sort();
  const passed = latest
    .filter((r) => r.conclusion === "success")
    .map((r) => r.name)
    .sort();
  return { state: failed.length ? "failed" : "green", failed, passed, total: latest.length };
}

/**
 * The checks on the default branch's head that the hold always reads: CI's and the security
 * workflow's aggregate jobs. The checks the branch's rules require are added to these.
 */
export const MAIN_CHECKS = ["build-and-test", "Security gate"];

/** MAIN_CHECKS plus the checks the default branch's rules require, sorted and distinct. Pure. */
export function mainCheckNames(required = []) {
  return [...new Set([...MAIN_CHECKS, ...required.filter((n) => n.length > 0)])].sort();
}

/** The status-check contexts a rules/branches answer requires; other rule types are ignored. Pure. */
export function requiredContexts(rules) {
  const out = [];
  for (const rule of rules) {
    if (rule?.type !== "required_status_checks") continue;
    const checks = rule.parameters?.required_status_checks;
    if (!Array.isArray(checks)) continue;
    for (const c of checks) if (typeof c?.context === "string") out.push(c.context);
  }
  return out;
}

/** The named checks still running on the default branch's head. Report only. Pure. */
export function mainInFlight(runs, names = MAIN_CHECKS) {
  const latest = latestChecks(runs.filter((r) => names.includes(r.name)));
  return latest
    .filter((r) => r.status !== "completed")
    .map((r) => r.name)
    .sort();
}

/**
 * Whether the default branch is red: the newest result of each named check on its head commit.
 * Pending or absent checks are not red, so a fresh merge does not hold every pull request while its
 * own CI runs. Pure.
 */
export function mainRed(runs, names = MAIN_CHECKS) {
  const latest = latestChecks(runs.filter((r) => names.includes(r.name)));
  return latest
    .filter((r) => r.status === "completed" && !OK.has(r.conclusion))
    .map((r) => r.name)
    .sort();
}

/**
 * With `[review] max_behind` set: over it, or behind at all while main's required CI is still
 * running on its head. Unset, nothing. Pure.
 */
function stalenessReasons(main, behind, maxBehind) {
  if (typeof maxBehind !== "number" || typeof behind !== "number") return [];
  const out = [];
  if (behind > maxBehind)
    out.push(
      `the head is ${behind} commits behind the default branch, over [review] max_behind = ${maxBehind}: ` +
        "update the branch so CI runs on what the merge would produce",
    );
  const running = main?.inFlight ?? [];
  if (main && running.length && behind > 0)
    out.push(
      `the default branch's CI is still running at \`${main.sha.slice(0, 12)}\` (${running.join(", ")}) ` +
        `and the head is ${behind} commits behind it: re-run after main's CI settles`,
    );
  return out;
}

/**
 * Whether merging this commit repairs a red default branch: every check is green here, the head is
 * not behind main (so CI ran on main plus this change, which is what the merge produces), and each
 * check that is red on main ran and succeeded here. A skipped run proves nothing, so it does not
 * count. Pure.
 */
export function repairsMain(main, checks, behind) {
  if (!main?.red.length || checks.state !== "green" || behind !== 0) return false;
  const passed = new Set(checks.passed ?? []);
  return main.red.every((name) => passed.has(name));
}

/** The hold for a red default branch, or nothing when main is green or this commit repairs it. Pure. */
function mainRedReasons(main, checks, behind) {
  if (!main?.red.length || repairsMain(main, checks, behind)) return [];
  return [
    `the default branch is red at \`${main.sha.slice(0, 12)}\` (${main.red.join(", ")} failed): ` +
      "a merge now would stack on the breakage, so a person approves until main is green again. " +
      "A commit that is current with main and passes those checks itself is approved as a repair",
  ];
}

/** What the App does for one pull request at one commit. Pure. */
export function decide({
  sha,
  checks,
  protectedPaths,
  widePaths = [],
  changedLines,
  fileCount,
  truncated,
  main = null,
  behind = null,
  maxBehind,
}) {
  const head = `${MARK}\nkit review gate at \`${sha.slice(0, 12)}\``;
  const reasons = [];
  if (checks.state === "failed") reasons.push(`checks did not pass: ${checks.failed.join(", ")}`);
  if (protectedPaths.length) {
    const classes = [...new Set(protectedPaths.flatMap((p) => p.classes))].sort().join(", ");
    const list = protectedPaths
      .slice(0, 10)
      .map((p) => `\`${p.path}\``)
      .join(", ");
    reasons.push(`touches protected paths (${classes}), which the owner approves: ${list}`);
  }
  if (widePaths.length) {
    const list = widePaths
      .slice(0, 10)
      .map((p) => `\`${p.path}\` (${p.importers} importers)`)
      .join(", ");
    reasons.push(`changes modules many others import, which the owner approves: ${list}`);
  }
  if (truncated)
    reasons.push("the file list was truncated by the API, so not every path was classified");
  reasons.push(...mainRedReasons(main, checks, behind));
  reasons.push(...stalenessReasons(main, behind, maxBehind));
  if (changedLines > MAX_CHANGED_LINES)
    reasons.push(
      `${changedLines} changed lines, over the ${MAX_CHANGED_LINES}-line limit for a gate-only approval`,
    );
  if (reasons.length) {
    return { event: "COMMENT", body: `${head}: **not approved**.\n\n- ${reasons.join("\n- ")}` };
  }
  return {
    event: "APPROVE",
    body:
      `${head}: **gates passed**. All ${checks.total} checks passed on this commit, no file is in a ` +
      `protected class, ${fileCount} files and ${changedLines} lines changed. This approval is ` +
      "deterministic; it does not judge what the change is for." +
      (repairsMain(main, checks, behind)
        ? ` The default branch is red at \`${main.sha.slice(0, 12)}\` (${main.red.join(", ")}); ` +
          "this commit is current with it and passes those checks, so merging it repairs main."
        : ""),
  };
}

async function get(path, token, accept = "application/vnd.github+json") {
  const response = await fetch(`${API}${path}`, {
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
    headers: {
      Accept: accept,
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (!response.ok) throw new Error(`GET ${path}: HTTP ${response.status}`);
  return response.json();
}

async function getText(path, token) {
  const response = await fetch(`${API}${path}`, {
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
    headers: {
      Accept: "application/vnd.github.diff",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (!response.ok) throw new Error(`GET ${path} (diff): HTTP ${response.status}`);
  return response.text();
}

/**
 * The pull request is still open and its head is still the commit that was judged. The files, the
 * diff and the model review are read at the head of that moment, not at `sha`, so a push in
 * between would give the decision for one commit on the content of another. Any read failure
 * counts as "not the same", so a failure never approves.
 */
export async function headIsStill(repo, number, sha, token, read = get) {
  try {
    const pull = await read(`/repos/${repo}/pulls/${number}`, token);
    return pull.state === "open" && pull.head?.sha === sha;
  } catch {
    return false;
  }
}

async function paged(path, token, key, max = 30) {
  const all = [];
  for (let page = 1; page <= max; page++) {
    const sep = path.includes("?") ? "&" : "?";
    const body = await get(`${path}${sep}per_page=100&page=${page}`, token);
    const items = key ? body[key] : body;
    all.push(...items);
    if (items.length < 100) return { items: all, truncated: false };
  }
  return { items: all, truncated: true };
}

function sha40(value) {
  if (!/^[0-9a-f]{40}$/.test(String(value))) throw new Error("usage: <ready|decide> <40-hex sha>");
  return value;
}

async function openPullsAt(repo, sha, token) {
  const pulls = await get(`/repos/${repo}/commits/${sha}/pulls`, token);
  return pulls.filter((p) => p.state === "open" && !p.draft && p.head?.sha === sha);
}

async function ready(sha) {
  const { GITHUB_REPOSITORY: repo, GITHUB_TOKEN: token } = process.env;
  const pulls = await openPullsAt(repo, sha40(sha), token);
  const { items } = await paged(`/repos/${repo}/commits/${sha}/check-runs`, token, "check_runs");
  const isReady = pulls.length > 0 && checksState(items).state !== "pending";
  console.log(`open pull requests at ${sha.slice(0, 12)}: ${pulls.length}; ready=${isReady}`);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `ready=${isReady}\n`);
}

/** Identifies one deterministic decision; the model's wording varies, so it is not part of it. */
export function decisionKey(decision) {
  const digest = createHash("sha256").update(`${decision.event}\n${decision.body}`).digest("hex");
  return `<!-- kit-review-key:${digest.slice(0, 16)} -->`;
}

/** This decision was already posted at this commit (a changed outcome gets a new key). */
async function alreadyPosted(repo, pr, sha, key, token) {
  const { items } = await paged(`/repos/${repo}/pulls/${pr}/reviews`, token);
  return items.some((r) => r.commit_id === sha && String(r.body ?? "").includes(key));
}

/** Step B, only on what step A would approve. Any failure is a refusal, never an approval. */
async function withModel(repo, pull, decision, token) {
  const oauth = process.env.CLAUDE_CODE_OAUTH_TOKEN;
  if (decision.event !== "APPROVE" || !oauth) return decision;
  try {
    const diff = await getText(`/repos/${repo}/pulls/${pull.number}`, token);
    const model = process.env.REVIEWER_MODEL || undefined;
    const review = runModelReview({ diff, token: oauth, model });
    return withModelVerdict(decision, review);
  } catch (err) {
    const head = decision.body.split(":")[0];
    return {
      event: "COMMENT",
      body: `${head}: **not approved**. The gates passed, but the model review did not complete: ${err.message}.`,
    };
  }
}

async function post(repo, pr, sha, decision, appToken) {
  const response = await fetch(`${API}/repos/${repo}/pulls/${pr}/reviews`, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${appToken}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ commit_id: sha, event: decision.event, body: decision.body }),
  });
  if (!response.ok) throw new Error(`POST review on #${pr}: HTTP ${response.status}`);
}

/**
 * The default branch's head, the checks its rules require that are red there, and those still
 * running. A read failure throws, so nothing is approved.
 */
async function defaultBranchState(repo, token) {
  const { default_branch: branch } = await get(`/repos/${repo}`, token);
  const head = await get(`/repos/${repo}/commits/${encodeURIComponent(branch)}`, token);
  const rules = await paged(`/repos/${repo}/rules/branches/${encodeURIComponent(branch)}`, token);
  if (rules.truncated) throw new Error(`more rules on ${branch} than one read holds`);
  const names = mainCheckNames(requiredContexts(rules.items));
  const runs = (
    await paged(`/repos/${repo}/commits/${sha40(head.sha)}/check-runs`, token, "check_runs")
  ).items;
  return { sha: head.sha, red: mainRed(runs, names), inFlight: mainInFlight(runs, names) };
}

/** `[review] max_behind` of this checkout (the default branch), or undefined when unset. */
async function maxBehindHere() {
  let text;
  try {
    text = readFileSync(join(process.cwd(), ".kit.toml"), "utf8");
  } catch (err) {
    if (err.code === "ENOENT") return undefined;
    throw err;
  }
  const { maxBehindFromToml } = await import(
    pathToFileURL(`${process.cwd()}/dist/config-review.js`).href
  );
  return maxBehindFromToml(text);
}

/** Commits the default branch's head has that `sha` does not. A read failure throws. */
async function behindBy(repo, mainSha, sha, token) {
  const cmp = await get(`/repos/${repo}/compare/${sha40(mainSha)}...${sha40(sha)}`, token);
  if (!Number.isInteger(cmp.behind_by))
    throw new Error(`compare ${sha.slice(0, 12)}: no behind_by`);
  return cmp.behind_by;
}

async function decideAll(sha) {
  const { GITHUB_REPOSITORY: repo, GITHUB_TOKEN: token } = process.env;
  const { loadProtectedPathRules, classifyProtectedPaths } = await import(
    pathToFileURL(`${process.cwd()}/dist/review-protected-paths.js`).href
  );
  const rules = loadProtectedPathRules(process.cwd());
  // Counted on this checkout (the default branch), so a pull request cannot shrink the count.
  const { importerCounts, widePaths } = await import(
    pathToFileURL(`${process.cwd()}/dist/review-protected-paths-wide.js`).href
  );
  const importers = importerCounts(process.cwd());
  const { unreadableConstantsNote } = await import(
    pathToFileURL(`${process.cwd()}/dist/review-unreadable-constants.js`).href
  );
  const runs = (await paged(`/repos/${repo}/commits/${sha40(sha)}/check-runs`, token, "check_runs"))
    .items;
  const checks = checksState(runs);
  if (checks.state === "pending") return console.log("checks still running; nothing to decide");
  const main = await defaultBranchState(repo, token);
  const maxBehind = await maxBehindHere();
  // Read only when set, or when main is red (a repair must be current with it): otherwise the
  // App's decision does not depend on it.
  const behind =
    maxBehind === undefined && !main.red.length ? null : await behindBy(repo, main.sha, sha, token);
  let appToken = null;
  for (const pull of await openPullsAt(repo, sha, token)) {
    const files = await paged(`/repos/${repo}/pulls/${pull.number}/files`, token);
    if (!(await headIsStill(repo, pull.number, sha, token))) {
      console.log(
        `#${pull.number}: head moved while reading the files; the new push is judged on its own run`,
      );
      continue;
    }
    const paths = files.items.flatMap((f) => [f.filename, f.previous_filename].filter(Boolean));
    const decision = decide({
      sha,
      checks,
      protectedPaths: classifyProtectedPaths(paths, rules),
      widePaths: widePaths(paths, importers),
      changedLines: files.items.reduce((n, f) => n + (f.additions ?? 0) + (f.deletions ?? 0), 0),
      fileCount: files.items.length,
      truncated: files.truncated,
      main,
      behind,
      maxBehind,
    });
    const key = decisionKey(decision);
    if (await alreadyPosted(repo, pull.number, sha, key, token)) {
      console.log(`#${pull.number}: ${decision.event} already decided at this commit`);
      continue;
    }
    const final = await withModel(repo, pull, decision, token);
    if (!(await headIsStill(repo, pull.number, sha, token))) {
      console.log(
        `#${pull.number}: head moved during the review; nothing posted for ${sha.slice(0, 12)}`,
      );
      continue;
    }
    appToken ??= await installationToken();
    const body = `${final.body}${unreadableConstantsNote(files.items)}\n${key}`;
    await post(repo, pull.number, sha, { ...final, body }, appToken);
    console.log(`#${pull.number}: ${final.event}`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [mode, sha] = process.argv.slice(2);
  const run =
    mode === "ready"
      ? ready(sha)
      : mode === "decide"
        ? decideAll(sha)
        : Promise.reject(new Error("usage: <ready|decide> <sha>"));
  run.catch((err) => {
    console.error(`agent-review-gate: ${err.message}`);
    process.exit(1);
  });
}
