/**
 * One run of the pull request worker, as `kit pr-worker install` schedules it: every five minutes,
 * for one repository and one agent. The work itself is `.github/actions/pr-follow-up/follow-up.mjs`
 * in a checkout that kit cloned for this worker; this module decides whether that may start.
 *
 * **The checkout stays current by fast-forward, before every run.** The worker and the bot must
 * speak the same comment format, and the agent must read today's AGENTS.md and gates, so a copy
 * frozen at install time goes wrong without a word. A fast-forward can only bring what a person merged
 * into the default branch, which is what the README trusts. Everything else stops the run: another
 * branch, a changed tracked file, a commit of its own, another origin, a fetch that fails. kit
 * never resets the checkout, because a reset could throw away an agent's work.
 *
 * One run at a time: a lock file with the process id, for the schedulers that would start a second
 * (cron). The log is private, limited per run, and kept for the current and the previous file.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { sanitizeDisplayText } from "./display-text.js";
import { parseGitRemote } from "./branch-protection-audit.js";
import { agentProblem } from "./pr-worker-ready.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";
import { writeFileExclusiveSync } from "./utils/exclusive-file.js";
import { secureDir, secureFile } from "./utils/secure-perms.js";
import type { Scheduler } from "./pr-worker-schedule.js";

export const WORKER_AGENTS = ["codex", "agy", "claude"] as const;
export type WorkerAgent = (typeof WORKER_AGENTS)[number];
export const FOLLOW_UP = [".github", "actions", "pr-follow-up", "follow-up.mjs"];

const LOG_MAX = 1_000_000;
const RUN_LOG_MAX = 1_000_000;
const RUN_TIMEOUT_MS = 75 * 60_000; // follow-up.mjs stops its agent, and the checks, before that
const LOCK_MAX_MS = 2 * 60 * 60_000;

/** What `install` records. No token: the worker uses the login that gh and the agent store. */
export interface WorkerState {
  repo: string;
  agent: WorkerAgent;
  branch: string;
  scheduler: Scheduler;
  /** The person's PATH at install time: a scheduler starts with almost none. */
  path: string;
  /** Folders that select an account (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `GH_CONFIG_DIR`). */
  context: Record<string, string>;
}

export interface LastRun {
  at: string;
  result: "ok" | "failed" | "refused";
  detail: string;
}

export function isAgent(value: string): value is WorkerAgent {
  return (WORKER_AGENTS as readonly string[]).includes(value);
}

/** A name for one worker that is safe in a file name, a unit name and a task name. */
export function workerId(repo: string, agent: WorkerAgent): string {
  const hash = createHash("sha256").update(repo.toLowerCase()).digest("hex").slice(0, 8);
  const name = (repo.split("/")[1] ?? "").toLowerCase().replaceAll(/[^a-z0-9]+/g, "-");
  return `${name.slice(0, 40)}-${hash}-${agent}`;
}

export function workersRoot(home: string): string {
  return join(home, ".kit", "pr-worker");
}

export function workerPaths(home: string, id: string) {
  const dir = join(workersRoot(home), id);
  return {
    dir,
    checkout: join(dir, "checkout"),
    /** Where Codex edits. The checkout holds the scripts that judge its work, so it stays out. */
    work: join(dir, "work"),
    state: join(dir, "worker.json"),
    last: join(dir, "last.json"),
    log: join(dir, "worker.log"),
    lock: join(dir, "lock"),
  };
}
export type WorkerPaths = ReturnType<typeof workerPaths>;

/** The folder an agent starts in: it reads its gates from there, and a person trusts that path. */
export function agentFolder(paths: WorkerPaths, agent: WorkerAgent): string {
  return agent === "codex" ? paths.work : paths.checkout;
}

function readJson(path: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(readFileSync(path, "utf8"));
    return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The recorded worker, or null when it is absent or not what `install` writes. */
export function readState(paths: WorkerPaths): WorkerState | null {
  const s = readJson(paths.state);
  if (!s || typeof s.repo !== "string" || typeof s.agent !== "string" || !isAgent(s.agent)) {
    return null;
  }
  const remote = parseGitRemote(`https://github.com/${s.repo}`);
  if (!remote || typeof s.branch !== "string" || !isBranch(s.branch)) return null;
  if (typeof s.path !== "string" || !s.context || typeof s.context !== "object") return null;
  return s as unknown as WorkerState;
}

export function readLast(paths: WorkerPaths): LastRun | null {
  const last = readJson(paths.last);
  if (!last || ![last.at, last.result, last.detail].every((x) => typeof x === "string"))
    return null;
  return last as unknown as LastRun;
}

export function writePrivate(path: string, content: string | Buffer): void {
  writeFileSync(path, content, { mode: 0o600 });
  secureFile(path);
}

export function privateDir(path: string): void {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  secureDir(path);
}

/** A branch name that can stand in a git argument. */
export function isBranch(name: string): boolean {
  return /^[A-Za-z0-9_][\w./-]{0,200}$/.test(name) && !name.includes("..");
}

/** The environment for git, gh and the agent. */
export function workerEnv(
  state: Pick<WorkerState, "path" | "context">,
  env: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(env)) if (!/^path$/i.test(key)) out[key] = value;
  return { ...out, ...state.context, PATH: state.path, GIT_TERMINAL_PROMPT: "0" };
}

/** git in the checkout without its hooks: a pull runs none of the repository's own code. */
async function git(checkout: string, env: NodeJS.ProcessEnv, ...args: string[]) {
  const full = ["-C", checkout, "-c", "core.hooksPath=/dev/null", ...args];
  const r = await execFileNoThrow("git", full, { env, timeout: 120_000 });
  return { ok: r.ok, out: r.stdout.trim(), err: r.stderr.trim().slice(0, 300) };
}

/** Why the checkout is not a clean checkout of the default branch of `repo`, or null. */
export async function checkoutProblem(
  checkout: string,
  state: Pick<WorkerState, "repo" | "branch">,
  env: NodeJS.ProcessEnv,
): Promise<string | null> {
  if (!existsSync(checkout)) return "the checkout is missing";
  const top = await git(checkout, env, "rev-parse", "--show-toplevel");
  if (!top.ok || realpathSync.native(top.out) !== realpathSync.native(checkout)) {
    return "it is not a git checkout of its own";
  }
  const origin = parseGitRemote((await git(checkout, env, "remote", "get-url", "origin")).out);
  if (origin?.host !== "github.com" || origin.path.toLowerCase() !== state.repo.toLowerCase()) {
    return `its origin is not ${state.repo}`;
  }
  const head = await git(checkout, env, "symbolic-ref", "--quiet", "--short", "HEAD");
  if (head.out !== state.branch) return `it is not on the default branch ${state.branch}`;
  const changed = await git(checkout, env, "status", "--porcelain", "--untracked-files=no");
  if (!changed.ok || changed.out !== "") return "a tracked file is changed";
  return null;
}

/** Check, fast-forward to the default branch, check again. Null when the worker may start. */
export async function refreshCheckout(
  checkout: string,
  state: Pick<WorkerState, "repo" | "branch">,
  env: NodeJS.ProcessEnv,
): Promise<string | null> {
  const before = await checkoutProblem(checkout, state, env);
  if (before) return before;
  const remote = `refs/remotes/origin/${state.branch}`;
  const spec = `+refs/heads/${state.branch}:${remote}`;
  const fetched = await git(checkout, env, "fetch", "--quiet", "origin", spec);
  if (!fetched.ok) return `git fetch failed: ${fetched.err}`;
  await git(checkout, env, "merge", "--quiet", "--ff-only", remote);
  const [head, base] = [
    await git(checkout, env, "rev-parse", "HEAD"),
    await git(checkout, env, "rev-parse", remote),
  ];
  if (!head.ok || head.out !== base.out) return "it holds commits that the default branch does not";
  if (!existsSync(join(checkout, ...FOLLOW_UP))) return `${FOLLOW_UP.join("/")} is missing`;
  return checkoutProblem(checkout, state, env);
}

function alive(pid: unknown): boolean {
  if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** Whether this process now holds the lock. A dead process's lock, or one over two hours, is taken. */
export function takeLock(path: string, now: number = Date.now()): boolean {
  const mine = JSON.stringify({ pid: process.pid, at: now });
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      writeFileExclusiveSync(path, mine, 0o600);
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
    const held = readJson(path);
    if (held && alive(held.pid) && now - Number(held.at) < LOCK_MAX_MS) return false;
    rmSync(path, { force: true });
  }
  return false;
}

function log(paths: WorkerPaths, text: string | Buffer): void {
  appendFileSync(paths.log, text, { mode: 0o600 });
}

/** Keeps the current log and one older. */
export function rotateLog(paths: WorkerPaths): void {
  if (existsSync(paths.log) && statSync(paths.log).size > LOG_MAX) {
    renameSync(paths.log, `${paths.log}.1`);
  }
  if (!existsSync(paths.log)) writePrivate(paths.log, "");
}

/** Runs follow-up.mjs and copies its output to the log, up to a limit per run. */
function followUp(
  paths: WorkerPaths,
  state: WorkerState,
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; bytes: number; why: string }> {
  return new Promise((done) => {
    const script = join(paths.checkout, ...FOLLOW_UP);
    const child = spawn(process.execPath, [script, "work", state.repo, state.agent], {
      cwd: paths.checkout,
      // The kit that runs now checks what Codex wrote, and says which paths a person must merge.
      env: { ...env, KIT_PR_WORKER_CLI: process.argv[1] },
      stdio: ["ignore", "pipe", "pipe"],
      timeout: RUN_TIMEOUT_MS,
      windowsHide: true,
    });
    let bytes = 0;
    let end = "";
    const copy = (chunk: Buffer): void => {
      const room = RUN_LOG_MAX - bytes;
      bytes += chunk.length;
      end = (end + chunk.toString("utf8")).slice(-4000);
      if (room > 0) log(paths, chunk.subarray(0, room));
      if (room > 0 && chunk.length >= room) log(paths, "\n[kit] the rest of this run is cut off\n");
    };
    child.stdout.on("data", copy);
    child.stderr.on("data", copy);
    const why = () => sanitizeDisplayText(/^PR #\d+: .*$/gm.exec(end)?.[0] ?? "").slice(0, 300);
    child.on("error", () => done({ code: null, bytes, why: why() }));
    child.on("close", (code) => done({ code, bytes, why: why() }));
  });
}

/** Whether the agent may start; `agentProblem` for this computer's home unless a test says so. */
export type Ready = (paths: WorkerPaths, state: WorkerState) => string | null;
export const gatesReady: Ready = (paths, state) =>
  agentProblem(agentFolder(paths, state.agent), state.agent, homedir(), workerEnv(state));

async function attempt(
  paths: WorkerPaths,
  state: WorkerState,
  ready: Ready,
): Promise<Omit<LastRun, "at">> {
  const env = workerEnv(state);
  const problem = await refreshCheckout(paths.checkout, state, env);
  if (problem) return { result: "refused", detail: `${problem} (${paths.checkout})` };
  // Before follow-up.mjs: a refusal here claims no repair and uses up no attempt.
  const blocked = ready(paths, state);
  if (blocked) return { result: "refused", detail: blocked };
  const { code, bytes, why } = await followUp(paths, state, env);
  if (code !== 0) {
    return { result: "failed", detail: why || `the worker ended with ${code ?? "a signal"}` };
  }
  const detail = bytes === 0 ? `no repair was queued for ${state.agent}` : "a repair was run";
  return { result: "ok", detail };
}

/** One scheduled run. Null when another run holds the lock; otherwise what `status` shows. */
export async function runWorker(
  paths: WorkerPaths,
  state: WorkerState,
  ready: Ready = gatesReady,
): Promise<LastRun | null> {
  if (!takeLock(paths.lock)) return null;
  const at = new Date().toISOString();
  try {
    rotateLog(paths);
    const last = { at, ...(await attempt(paths, state, ready)) };
    log(paths, `[kit] ${at} ${last.result}: ${last.detail}\n`);
    writePrivate(paths.last, `${JSON.stringify(last)}\n`);
    return last;
  } finally {
    rmSync(paths.lock, { force: true });
  }
}
