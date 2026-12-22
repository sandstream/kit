/**
 * How many finished pull requests wait for a person (kit-research `software-singularity-vs-kit`,
 * D2; the owner said yes to a warning on 2026-12-22, not to a gate). Agents open pull requests
 * faster than a person merges them, so the queue in front of the person is the limit.
 *
 * **Finished** is an open, non-draft pull request that has no conflict and whose every check is
 * green, neutral or skipped. The row warns when more than `[governance.agent] max_ready_prs`
 * (default 8) wait, and lists them oldest first. It refuses nothing.
 *
 * What it reads, over the same access as the other GitHub rows (`branch-protection-audit.ts`):
 *   - one page of open pull requests, oldest first. With at most the limit open it stops there:
 *     one request, and a pass;
 *   - above the limit, the repository (a token that cannot push cannot merge, so a clone of
 *     someone else's project gets no row) and then each pull request. GitHub's `mergeable_state`
 *     decides `clean`, `unstable` and `dirty` in one request; `blocked` and `behind` hide the reason,
 *     so its check runs and commit statuses are read too.
 *
 * Bounded: the oldest `MAX_READ` pull requests, `PARALLEL` at a time, none started after
 * `BUDGET_MS`. One that was not read, that GitHub has not decided yet or whose request failed is
 * undecided. When the undecided ones could change the answer, the row is a skip that says so.
 * No row where no pull request waits.
 */
import type { SecurityCheckResult } from "./security-types.js";

export const READY_PRS_ROW = "finished pull requests waiting";
export const DEFAULT_MAX_READY_PRS = 8;
const MAX_READ = 30;
const PARALLEL = 8;
const BUDGET_MS = 20_000;
const MAX_LISTED = 20;

/** Reads one GitHub REST URL; null or a throw when it cannot. */
export type ReadJson = (url: string) => Promise<unknown>;

type Json = Record<string, unknown>;
type State = "ready" | "checks" | "conflict" | "undecided";

interface OpenPull {
  number: number;
  created: number;
}

function record(value: unknown): Json {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Json)
    : {};
}

function row(status: SecurityCheckResult["status"], detail: string): SecurityCheckResult {
  return { category: "exposure", name: READY_PRS_ROW, status, detail };
}

/**
 * The row when kit could not look. A skip that says so: the other GitHub rows warn with
 * `didNotRun`, which `gateStatus` turns into a failed check, and a queue is no reason to fail one.
 */
export function readyUnverified(detail: string): SecurityCheckResult {
  return { ...row("skip", `could not read: ${detail}`), didNotRun: true };
}

/** `[governance.agent] max_ready_prs`, or the default when it is not a whole number from 0. */
export function readyLimit(value: unknown): number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0
    ? value
    : DEFAULT_MAX_READY_PRS;
}

/** Whether every check run and commit status of a commit is green, neutral or skipped. */
function checksState(runs: unknown, combined: unknown): State {
  const { check_runs: list, total_count: total } = record(runs);
  const { state, total_count: statuses } = record(combined);
  if (!Array.isArray(list) || typeof total !== "number" || typeof statuses !== "number") {
    return "undecided";
  }
  const green = list.every((run) =>
    ["success", "neutral", "skipped"].includes(String(record(run).conclusion)),
  );
  if (!green || (statuses > 0 && state !== "success")) return "checks";
  if (total > list.length) return "undecided";
  // GitHub blocks the merge and nothing has reported: nothing shows that the work is finished.
  return total + statuses > 0 ? "ready" : "checks";
}

async function pullState(base: string, pull: OpenPull, read: ReadJson): Promise<State> {
  const detail = record(await read(`${base}/pulls/${pull.number}`));
  if (detail.mergeable === false || detail.mergeable_state === "dirty") return "conflict";
  switch (detail.mergeable_state) {
    case "clean":
    case "has_hooks":
      return "ready";
    case "unstable":
      return "checks";
    case "blocked":
    case "behind":
      break;
    default:
      return "undecided";
  }
  const sha = record(detail.head).sha;
  if (typeof sha !== "string" || !/^[0-9a-f]{40,64}$/.test(sha)) return "undecided";
  const commit = `${base}/commits/${sha}`;
  const [runs, combined] = await Promise.all([
    read(`${commit}/check-runs?per_page=100`),
    read(`${commit}/status`),
  ]);
  return checksState(runs, combined);
}

/** Each pull request's state, `PARALLEL` at a time; undecided when a read fails or time is up. */
async function pullStates(
  base: string,
  pulls: readonly OpenPull[],
  read: ReadJson,
  now: () => number,
): Promise<State[]> {
  const deadline = now() + BUDGET_MS;
  const states: State[] = pulls.map(() => "undecided");
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < pulls.length && now() < deadline) {
      const i = next++;
      states[i] = await pullState(base, pulls[i]!, read).catch(() => "undecided" as const);
    }
  };
  await Promise.all(Array.from({ length: PARALLEL }, worker));
  return states;
}

function age(created: number, now: number): string {
  const hours = Math.max(0, Math.floor((now - created) / 3_600_000));
  return hours < 48 ? `${hours} h` : `${Math.floor(hours / 24)} d`;
}

/** "Of the rest: 3 with a check pending or failing, 1 with a conflict", or nothing. */
function restOf(states: readonly State[], drafts: number): string {
  const count = (state: State) => states.filter((s) => s === state).length;
  const parts = [
    [count("checks"), "with a check pending or failing"],
    [count("conflict"), "with a conflict"],
    [count("undecided"), "not decided"],
    [drafts, "draft"],
  ] as const;
  const shown = parts.filter(([n]) => n > 0).map(([n, what]) => `${n} ${what}`);
  return shown.length > 0 ? `. Of the rest: ${shown.join(", ")}` : "";
}

function openPulls(list: readonly unknown[]): OpenPull[] {
  return list
    .map(record)
    .filter((p) => p.draft !== true && Number.isInteger(p.number))
    .map((p) => ({ number: p.number as number, created: Date.parse(String(p.created_at)) }));
}

/** The row for `base` (`https://api.github.com/repos/<owner>/<repo>`), or none. Never throws. */
export async function readyPullRequests(
  base: string,
  limit: number,
  read: ReadJson,
  now: () => number = Date.now,
): Promise<SecurityCheckResult[]> {
  const query = `state=open&sort=created&direction=asc&per_page=${MAX_READ}`;
  let list: unknown;
  let project: Json;
  try {
    list = await read(`${base}/pulls?${query}`);
    if (!Array.isArray(list)) return [readyUnverified("open pull requests unavailable")];
    const full = list.length >= MAX_READ;
    const open = openPulls(list);
    if (open.length === 0 && !full) return [];
    if (open.length <= limit && !full) {
      return [row("pass", `${open.length} open, and the limit is ${limit}`)];
    }
    project = record(await read(base));
  } catch {
    return [readyUnverified("API request failed")];
  }
  if (record(project.permissions).push === false) return [];
  const pulls = openPulls(list);
  const states = await pullStates(base, pulls, read, now);
  return [verdict(pulls, states, { limit, listed: list.length, now: now() })];
}

function verdict(
  pulls: readonly OpenPull[],
  states: readonly State[],
  at: { limit: number; listed: number; now: number },
): SecurityCheckResult {
  const ready = pulls.filter((_, i) => states[i] === "ready");
  const undecided = states.filter((s) => s === "undecided").length;
  const full = at.listed >= MAX_READ;
  const bound = full ? ` Only the oldest ${MAX_READ} open pull requests are read.` : "";
  const rest = restOf(states, at.listed - pulls.length);
  if (ready.length > at.limit) {
    const shown = ready.slice(0, MAX_LISTED).map((p) => `#${p.number} (${age(p.created, at.now)})`);
    const more = ready.length > MAX_LISTED ? ` and ${ready.length - MAX_LISTED} more` : "";
    const least = full || undecided > 0 ? "at least " : "";
    return {
      ...row(
        "warn",
        `${least}${ready.length} wait for a person, and the limit is ${at.limit}. Oldest first: ` +
          `${shown.join(", ")}${more}${rest}.${bound}`,
      ),
      severity: "low",
      suggestion:
        "merge or close the oldest before more work is started; `[governance.agent] max_ready_prs` " +
        "in .kit.toml sets the limit",
    };
  }
  if (full || ready.length + undecided > at.limit) {
    return readyUnverified(
      `${ready.length} found finished, and the limit is ${at.limit}, but not every open pull ` +
        `request was decided${rest}.${bound}`,
    );
  }
  return row("pass", `${ready.length} finished, and the limit is ${at.limit}${rest}`);
}
