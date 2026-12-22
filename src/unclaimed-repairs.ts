/**
 * Pull request repairs that wait for a worker nobody runs. The follow-up workflow
 * (`.github/actions/pr-follow-up`) queues a repair as a bot comment, and a worker that a person
 * schedules on their own computer claims it with another. On 2026-12-22 this repository held 196
 * requests and 0 claims in its newest 600 comments, and nothing said that no worker ran.
 *
 * The row warns, never fails, about each open pull request whose newest request has had no claim
 * for an hour or that the bot marked overdue, per agent, and about those whose alert names no
 * agent. The hour runs from the first unclaimed request in a row: a new commit makes the bot ask
 * again, and that does not mean that a worker came by.
 *
 * Trust, as in `state.mjs`: a request counts only from the GitHub Actions bot, a claim only from
 * the author of the pull request. All other comment text is ignored, and none is printed.
 *
 * Bounded: the newest `PAGES` pages of comments, then the `MAX_READ` newest pull requests with an
 * open request, `PARALLEL` at a time, none started after `BUDGET_MS`. No row, and no request to
 * GitHub, in a repository without the follow-up files.
 */
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { ReadJson } from "./ready-pull-requests.js";
import type { SecurityCheckResult } from "./security-types.js";

export const REPAIRS_ROW = "pull request repairs without a worker";
const PAGES = 3;
const PER_PAGE = 100;
const MAX_READ = 30;
const PARALLEL = 8;
const BUDGET_MS = 20_000;
const HOUR_MS = 3_600_000;
const MAX_LISTED = 5;
const BOT = "github-actions[bot]";
const NOTICE =
  /^<!-- kit-follow:v1 (ready|request|overdue|blocked|unassigned) (codex|claude|agy|none) (?:ci|conflict|behind|green) [a-f0-9]{40} [a-f0-9]{40} [0-3] -->/;
const CLAIM = /^<!-- kit-claim:v1 (\d{1,19}) -->/;
const README = ".github/actions/pr-follow-up/README.md";

type Json = Record<string, unknown>;

interface Comment {
  id: number;
  pull: number;
  login: string;
  body: string;
  created: number;
}

/** Unclaimed requests in a row for one agent (`none`: the alert names no agent). */
interface Run {
  agent: string;
  since: number;
  overdue: boolean;
  claimed: boolean;
  ids: Set<number>;
  /** It starts with a reminder: the request itself is older than the comments that were read. */
  partial: boolean;
}

interface Waiting {
  pull: number;
  agent: string;
}

/** Whether the repository holds the follow-up; without it there is nothing to read. */
export function hasFollowUp(root: string): boolean {
  return existsSync(join(root, ".github", "actions", "pr-follow-up", "follow-up.mjs"));
}

function record(value: unknown): Json {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Json)
    : {};
}

function row(status: SecurityCheckResult["status"], detail: string): SecurityCheckResult {
  return { category: "exposure", name: REPAIRS_ROW, status, detail };
}

/** The row when kit could not look: a skip that says so, never a pass and never a failure. */
export function repairsUnverified(detail: string): SecurityCheckResult {
  return { ...row("skip", `could not read: ${detail}`), didNotRun: true };
}

function toComment(value: unknown): Comment[] {
  const { id, body, created_at: created, user, issue_url: url } = record(value);
  const pull = /\/issues\/(\d{1,15})$/.exec(String(url));
  const login = record(user).login;
  if (typeof id !== "number" || typeof body !== "string" || typeof login !== "string" || !pull) {
    return [];
  }
  return [{ id, body, login, pull: Number(pull[1]), created: Date.parse(String(created)) }];
}

/** The newest comments, oldest first, and whether older ones exist; null when a page is missing. */
async function newestComments(
  base: string,
  read: ReadJson,
): Promise<{ comments: Comment[]; full: boolean } | null> {
  const query = `sort=created&direction=desc&per_page=${PER_PAGE}`;
  const page = (n: number) => read(`${base}/issues/comments?${query}&page=${n}`);
  const pages = [await page(1)];
  if (Array.isArray(pages[0]) && pages[0].length >= PER_PAGE) {
    pages.push(...(await Promise.all(Array.from({ length: PAGES - 1 }, (_, i) => page(i + 2)))));
  }
  if (!pages.every(Array.isArray)) return null;
  const last = pages.at(-1) as unknown[];
  // A comment written between two requests moves another onto the next page: keep one of each.
  const byId = new Map(
    (pages as unknown[][]).flat().flatMap((c) => toComment(c).map((x) => [x.id, x] as const)),
  );
  const comments = [...byId.values()].sort((a, b) => a.id - b.id);
  return { comments, full: last.length >= PER_PAGE };
}

function afterNotice(run: Run | null, comment: Comment): Run | null {
  const match = NOTICE.exec(comment.body);
  if (!match) return run;
  const kind = match[1]!;
  if (kind === "ready" || kind === "blocked") return null;
  const agent = kind === "unassigned" ? "none" : match[2]!;
  const overdue = kind === "overdue";
  // A reminder can cross a claim in flight; only a new request asks again after a claim.
  if (run?.agent === agent && (!run.claimed || overdue)) {
    run.ids.add(comment.id);
    run.overdue ||= overdue;
    return run;
  }
  const since = comment.created;
  return { agent, since, overdue, claimed: false, ids: new Set([comment.id]), partial: overdue };
}

/** What waits on one pull request after its comments, oldest first. */
function openRun(comments: readonly Comment[], author: string | null): Run | null {
  let run: Run | null = null;
  for (const comment of comments) {
    if (comment.login === BOT) {
      run = afterNotice(run, comment);
      continue;
    }
    const claim = CLAIM.exec(comment.body);
    if (!run || !claim || comment.login !== author) continue;
    if (run.partial || run.ids.has(Number(claim[1]))) run.claimed = true;
  }
  return run;
}

/** The author of a pull request that the follow-up still acts on; null when it does not. */
function followedAuthor(issue: Json): string | null {
  const labels = Array.isArray(issue.labels) ? issue.labels : [];
  const off = labels.some((label) => String(record(label).name).toLowerCase() === "kit:off");
  const login = record(issue.user).login;
  if (issue.state !== "open" || issue.draft === true || off || !issue.pull_request) return null;
  return typeof login === "string" ? login : null;
}

/** Reads each pull request, `PARALLEL` at a time; undefined where a read failed or time was up. */
async function readIssues(
  base: string,
  pulls: readonly number[],
  read: ReadJson,
  now: () => number,
): Promise<(Json | undefined)[]> {
  const deadline = now() + BUDGET_MS;
  const issues: (Json | undefined)[] = pulls.map(() => undefined);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < pulls.length && now() < deadline) {
      const i = next++;
      const issue = record(await read(`${base}/issues/${pulls[i]}`).catch(() => null));
      if (typeof issue.state === "string") issues[i] = issue;
    }
  };
  await Promise.all(Array.from({ length: PARALLEL }, worker));
  return issues;
}

function list(waiting: readonly Waiting[]): string {
  const shown = waiting.slice(0, MAX_LISTED).map((w) => `#${w.pull}`);
  const more = waiting.length - shown.length;
  return `${shown.join(", ")}${more > 0 ? ` and ${more} more` : ""}`;
}

function warning(waiting: readonly Waiting[], bound: string, repo: string): SecurityCheckResult {
  const agents = ["codex", "claude", "agy"].filter((a) => waiting.some((w) => w.agent === a));
  const queued = waiting.filter((w) => w.agent !== "none");
  const unassigned = waiting.filter((w) => w.agent === "none");
  const detail: string[] = [];
  const suggestion: string[] = [];
  if (queued.length > 0) {
    const each = agents.map((a) => {
      const own = queued.filter((w) => w.agent === a);
      return `${a} ${own.length} (${list(own)})`;
    });
    detail.push(`${queued.length} queued for over an hour and not claimed: ${each.join(", ")}`);
    suggestion.push(
      `no worker runs for ${agents.join(", ")}: on the computer of the pull requests' author, ` +
        `schedule \`node .github/actions/pr-follow-up/follow-up.mjs work ${repo} ${agents[0]}\` ` +
        `every five minutes in a separate checkout of the default branch (${README}), or add the ` +
        "label `kit:off` to a pull request you repair yourself",
    );
  }
  if (unassigned.length > 0) {
    detail.push(`${unassigned.length} unassigned, so no agent is asked: ${list(unassigned)}`);
    suggestion.push(
      "assign one with a label (`kit:codex`, `kit:claude`, `kit:agy`) or a branch prefix " +
        "(`codex/`, `claude/`, `agy/`)",
    );
  }
  return {
    ...row("warn", `${detail.join("; ")}.${bound}`),
    severity: "low",
    suggestion: suggestion.join("; "),
  };
}

/** The row for `owner/name` on GitHub, or none where the bot has written nothing. Never throws. */
export async function unclaimedRepairs(
  repo: string,
  read: ReadJson,
  now: () => number = Date.now,
): Promise<SecurityCheckResult[]> {
  const base = `https://api.github.com/repos/${repo}`;
  try {
    const found = await newestComments(base, read);
    if (!found) return [repairsUnverified("pull request comments unavailable")];
    const notices = found.comments.filter((c) => c.login === BOT && NOTICE.test(c.body));
    if (notices.length === 0) return [];
    const byPull = new Map<number, Comment[]>();
    for (const c of found.comments) byPull.set(c.pull, [...(byPull.get(c.pull) ?? []), c]);
    const asked = [...byPull.keys()].filter((n) => openRun(byPull.get(n)!, null));
    const pulls = asked.sort((a, b) => b - a).slice(0, MAX_READ);
    // A login that cannot push is not the one to run a worker (a clone of someone else's project).
    const project = pulls.length > 0 ? record(await read(base)) : {};
    if (record(project.permissions).push === false) return [];
    const issues = await readIssues(base, pulls, read, now);
    const waiting = pulls.flatMap((pull, i): Waiting[] => {
      const author = followedAuthor(issues[i] ?? {});
      const run = author === null ? null : openRun(byPull.get(pull)!, author);
      if (!run || run.claimed) return [];
      return run.overdue || now() - run.since >= HOUR_MS ? [{ pull, agent: run.agent }] : [];
    });
    const unread = issues.filter((x) => !x).length + asked.length - pulls.length;
    const bound =
      (unread > 0 ? ` ${unread} pull request(s) were not read.` : "") +
      (found.full ? ` Only the newest ${PAGES * PER_PAGE} comments are read.` : "");
    if (waiting.length > 0) return [warning(waiting, bound, repo)];
    if (unread > 0) return [repairsUnverified(`${unread} pull request(s) with a queued repair`)];
    return [row("pass", `none has waited for over an hour.${bound}`)];
  } catch {
    return [repairsUnverified("API request failed")];
  }
}
