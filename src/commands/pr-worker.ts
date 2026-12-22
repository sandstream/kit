/**
 * `kit pr-worker`: schedule the pull request worker on this computer.
 *
 *   install <codex|agy|claude …> [--dry-run]   a person at a terminal, never an agent
 *   status [--json]                            installed or not, last run, last result
 *   remove <codex|agy|claude …>                takes away the schedule that kit wrote
 *   run <id>                                   what the schedule starts
 *
 * The follow-up workflow queues repairs; without a worker nobody makes them. An installed worker
 * runs an agent unattended with the person's logins, so nothing is installed by default, every
 * agent is named, and a person types the repository's name first. A terminal is not proof of a
 * person (ADR-0013); `gate-bash` refuses `install` and `run` in an agent's shell as well.
 */
import { existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, delimiter, dirname, isAbsolute } from "node:path";
import { createInterface } from "node:readline/promises";
import { detectAgentSession } from "../agent-session.js";
import { personCanAnswer } from "../approval-tokens.js";
import { parseGitRemote } from "../branch-protection-audit.js";
import { isNonInteractive } from "../environment.js";
import {
  agentFolder,
  checkoutProblem,
  FOLLOW_UP,
  gatesReady,
  isAgent,
  isBranch,
  privateDir,
  readLast,
  readState,
  refreshCheckout,
  runWorker,
  WORKER_AGENTS,
  workerEnv,
  workerId,
  workerPaths,
  workersRoot,
  writePrivate,
  type WorkerAgent,
  type WorkerPaths,
  type WorkerState,
} from "../pr-worker.js";
import {
  cronEntry,
  editCrontab,
  schedulePlan,
  type Plan,
  type Scheduler,
  type Step,
} from "../pr-worker-schedule.js";
import { wireGates } from "../pr-worker-ready.js";
import { askQuestion } from "../utils/askQuestion.js";
import { c } from "../utils/colors.js";
import { execFileNoThrow } from "../utils/execFileNoThrow.js";
import { hasFlag } from "../utils/flags.js";
import { findOnPath } from "../utils/path-lookup.js";
import { isBatchFile } from "../utils/win-npm-shim.js";

const USAGE =
  "usage: kit pr-worker <install <codex|agy|claude …> [--dry-run] | status [--json] | remove <codex|agy|claude …>>";
const AGY_NOTE =
  "kit cannot see whether Antigravity has asked you to trust that hook: start `agy` there once";
const QUIET_MS = 75 * 60_000; // one repair can take an hour
const README = ".github/actions/pr-follow-up/README.md";

function fail(message: string): false {
  console.error(`${c.red}✗ ${message}${c.reset}`);
  process.exitCode = 1;
  return false;
}

export async function cmdPrWorker(): Promise<boolean> {
  const sub = process.argv[3];
  const words = process.argv.slice(4).filter((a) => !a.startsWith("-"));
  if (sub === "status") return status();
  if (sub === "run") return run(words[0] ?? "");
  if (sub === "install" || sub === "remove") {
    const agents = [...new Set(words)];
    if (agents.length === 0 || !agents.every(isAgent)) return fail(USAGE);
    return sub === "install" ? install(agents) : remove(agents);
  }
  return fail(USAGE);
}

// ── What this computer has ─────────────────────────────────────────────────

/** The person's PATH without relative entries, which would follow the worker into a checkout. */
function absolutePath(env: NodeJS.ProcessEnv): string {
  const parts = (env.PATH ?? env.Path ?? "").split(delimiter);
  return parts.filter((p) => isAbsolute(p)).join(delimiter);
}

/** Only folders that select an account. Never a token: a worker uses stored logins. */
function accountFolders(env: NodeJS.ProcessEnv): Record<string, string> {
  const names = ["CODEX_HOME", "CLAUDE_CONFIG_DIR", "GH_CONFIG_DIR"];
  return Object.fromEntries(names.flatMap((n) => (env[n] ? [[n, env[n]]] : [])));
}

/** The environment a scheduled run has: no token that is only set in this terminal. */
function storedLogins(): NodeJS.ProcessEnv {
  const env = workerEnv({ path: absolutePath(process.env), context: {} });
  delete env.GH_TOKEN;
  delete env.GITHUB_TOKEN;
  return env;
}

async function origin(): Promise<{ repo: string; url: string } | null> {
  const r = await execFileNoThrow("git", ["remote", "get-url", "origin"]);
  const remote = r.ok ? parseGitRemote(r.stdout) : null;
  if (remote?.host !== "github.com") return null;
  const ssh = r.stdout.trim().toLowerCase().startsWith("git@");
  const base = ssh ? "git@github.com:" : "https://github.com/";
  return { repo: remote.path, url: `${base}${remote.path}.git` };
}

async function scheduler(env: NodeJS.ProcessEnv): Promise<Scheduler | null> {
  if (process.platform === "darwin") return "launchd";
  if (process.platform === "win32") return "schtasks";
  const probe = await execFileNoThrow("systemctl", ["--user", "show", "--property=Version"], {
    env,
  });
  if (probe.ok) return "systemd";
  return findOnPath("crontab", env, process.platform, "/") ? "cron" : null;
}

interface Found {
  login: string;
  branch: string;
  scheduler: Scheduler;
}

/** Everything a worker needs, named one by one; null when something is missing. */
async function preconditions(repo: string, agents: WorkerAgent[]): Promise<Found | null> {
  const env = storedLogins();
  const has = (tool: string) => findOnPath(tool, env, process.platform, homedir());
  const gh = async (path: string, field: string) => {
    const r = await execFileNoThrow("gh", ["api", path, "--jq", field], { env });
    return r.ok ? r.stdout.trim() : "";
  };
  const login = has("gh") ? await gh("user", ".login") : "";
  const facts = login ? await gh(`repos/${repo}`, "[.default_branch, .permissions.push]") : "";
  const [branch, push] = facts.startsWith("[") ? (JSON.parse(facts) as unknown[]) : [];
  const system = await scheduler(env);
  const major = Number.parseInt(process.versions.node, 10);
  const npx = /[\\/]_npx[\\/]/.test(process.argv[1] ?? "");
  const rows: [ok: boolean, name: string, fix: string][] = [
    [major >= 22, `Node.js 22 or later (${process.versions.node})`, "install a newer Node.js"],
    [!npx, "kit installed", "npx keeps kit in a cache: run `npm i -g sandstream-kit` first"],
    [has("git") !== null, "git", "install git"],
    [login !== "", `GitHub CLI signed in${login && ` as ${login}`}`, "run `gh auth login`"],
    [push === true, `${login || "the login"} may push to ${repo}`, "sign in with another account"],
    [typeof branch === "string" && isBranch(branch), "default branch known", "check the login"],
    [system !== null, `a scheduler (${system ?? "none"})`, "needs a systemd user session or cron"],
    ...agents.map((agent): [boolean, string, string] => {
      const path = has(agent);
      const batch = path !== null && isBatchFile(path);
      return [
        path !== null && !batch,
        `the ${agent} command`,
        batch ? `${path} is a script the worker cannot start; it needs ${agent}.exe` : "install it",
      ];
    }),
  ];
  for (const [ok, name, fix] of rows)
    console.log(ok ? `  ${c.green}✓${c.reset} ${name}` : `  ${c.red}✗ ${name}${c.reset}: ${fix}`);
  if (rows.some(([ok]) => !ok) || !system) return null;
  return { login, branch: branch as string, scheduler: system };
}

// ── install ────────────────────────────────────────────────────────────────

/**
 * What the schedule starts. `node` as PATH names it: `process.execPath` is the resolved file, which
 * a Homebrew or nvm upgrade deletes.
 */
function workerCommand(id: string): string[] {
  const node = findOnPath("node", storedLogins(), process.platform, homedir());
  const program = node && !isBatchFile(node) ? node : process.execPath;
  return [program, process.argv[1] ?? "", "pr-worker", "run", id];
}

function planFor(system: Scheduler, id: string): Plan {
  return schedulePlan(system, {
    id,
    command: workerCommand(id),
    dir: workerPaths(homedir(), id).dir,
    home: homedir(),
    configHome: process.env.XDG_CONFIG_HOME,
    uid: process.getuid?.(),
  });
}

function explain(repo: string, agents: WorkerAgent[], login: string): void {
  console.log(`
${c.bold}What you are about to allow${c.reset}
Every five minutes, also while you are away, this computer looks for one repair that waits on
${repo} and starts ${agents.join(" or ")} on it. Nobody is asked first. The agent:
  - runs as you: your GitHub login (${login}), your agent account and what it costs, your files;
  - reads pull request text, code and logs, and runs that branch's code and tests here;
  - commits and pushes to the branch of a pull request that ${login} opened, up to three times.
It is told not to merge, force push or change permissions. That is an instruction, not a lock:
what holds is the agent's own sandbox, kit's gates and the branch protection on GitHub.
Everything merged into the default branch runs here at the next start, since the worker follows it.`);
  console.log(`
${c.yellow}!${c.reset} Nobody answers the agent's own questions, so it does only what its settings allow unasked.
  Codex gets no network and cannot write \`.git\`. kit's script checks what it wrote, commits and
  pushes. It checks for secrets, builds, lints and runs the nearest tests. CI does the rest.`);
  if (agents.includes("claude"))
    console.log(`
${c.yellow}! claude:${c.reset} if a Claude cloud session already watches the same pull requests, two sessions
  push to the same branch. Start with \`codex\` and \`agy\`, and hand them a pull request with the
  label \`kit:codex\` or \`kit:agy\`. \`kit:off\` pauses one.`);
}

/** A person at a terminal types the repository's name. Never true in an agent's session. */
async function personAgrees(repo: string): Promise<boolean> {
  const present = personCanAnswer({
    stdinTTY: process.stdin.isTTY === true,
    stdoutTTY: process.stdout.isTTY === true,
    nonInteractive: isNonInteractive(),
  });
  if (!present || detectAgentSession(process.env)) {
    return fail(
      "not installed: this needs a person at a terminal. An agent, CI or piped input cannot " +
        "answer; --dry-run shows what would be written",
    );
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const typed = await askQuestion(rl, `\nType ${c.bold}${repo}${c.reset} to install: `);
  rl.close();
  return typed?.trim() === repo || fail("not installed: the typed name did not match");
}

function shown(step: Step): string {
  return [step.file, ...step.args].join(" ");
}

function dryRun(plan: Plan, paths: WorkerPaths, state: WorkerState, url: string): void {
  console.log(`\n${c.bold}${state.agent}${c.reset} (${plan.scheduler})`);
  if (!existsSync(paths.checkout)) console.log(`git clone ${url} ${paths.checkout}`);
  if (agentFolder(paths, state.agent) !== paths.checkout)
    console.log(`git clone ${paths.checkout} ${paths.work}`);
  console.log(
    `wire kit's gates for ${state.agent} there (its hook file, .git/hooks/post-checkout, ~/.kit/bin/kit)`,
  );
  console.log(`write ${paths.state}\n${JSON.stringify(state, null, 2)}`);
  for (const file of plan.files) console.log(`write ${file.path}\n${file.content}`);
  if (plan.scheduler === "cron") console.log("(your other crontab lines stay as they are)");
  for (const step of plan.start) console.log(`run ${shown(step)}`);
}

async function install(agents: WorkerAgent[]): Promise<boolean> {
  const from = await origin();
  if (!from) return fail("run this in a clone of the GitHub repository the worker is for");
  if (!existsSync(FOLLOW_UP.join("/")))
    return fail(`${FOLLOW_UP.join("/")} is missing here: run this at the root, and see ${README}`);
  console.log(`${c.bold}kit pr-worker${c.reset}  ${from.repo}`);
  const found = await preconditions(from.repo, agents);
  if (!found) return fail("nothing was written");
  explain(from.repo, agents, found.login);
  const dry = hasFlag(process.argv, "--dry-run");
  if (!dry && !(await personAgrees(from.repo))) return false;
  for (const agent of agents) {
    const id = workerId(from.repo, agent);
    const paths = workerPaths(homedir(), id);
    const state: WorkerState = {
      repo: from.repo,
      agent,
      branch: found.branch,
      scheduler: found.scheduler,
      path: absolutePath(process.env),
      context: accountFolders(process.env),
    };
    const plan = planFor(found.scheduler, id);
    if (dry) dryRun(plan, paths, state, from.url);
    else if (!(await installOne(plan, paths, state, from.url))) return false;
  }
  if (dry) console.log(`\n${c.dim}dry run: nothing was written${c.reset}`);
  return true;
}

async function installOne(plan: Plan, paths: WorkerPaths, state: WorkerState, url: string) {
  const env = { ...storedLogins(), ...state.context };
  privateDir(paths.dir);
  if (!existsSync(paths.checkout)) {
    const args = ["clone", "--quiet", "--branch", state.branch, url, paths.checkout];
    const cloned = await execFileNoThrow("git", args, { env, timeout: 600_000 });
    if (!cloned.ok) return fail(`git clone failed: ${cloned.stderr.trim()}`);
  }
  const problem = await refreshCheckout(paths.checkout, state, env);
  if (problem) return fail(`${paths.checkout}: ${problem}. No schedule was written`);
  // The person just agreed to this agent, so its gates go in now; `run` refuses without them.
  const unwired =
    (await workFolder(paths, state, url, env)) ??
    (await wireGates(agentFolder(paths, state.agent), state.agent)) ??
    (await checkoutProblem(paths.checkout, state, env));
  if (unwired) return fail(`kit's gates were not wired: ${unwired}. No schedule was written`);
  writePrivate(paths.state, `${JSON.stringify(state, null, 2)}\n`);
  if (!(await start(plan, basename(paths.dir)))) return false;
  console.log(
    `\n${c.green}✓${c.reset} ${state.agent} runs every five minutes (${plan.scheduler}), log: ${paths.log}`,
  );
  console.log(`  kit's gates for ${state.agent} are wired in ${agentFolder(paths, state.agent)}`);
  const blocked = gatesReady(paths, state);
  if (blocked) console.log(`  ${c.yellow}! no run starts yet${c.reset}: ${blocked}`);
  if (state.agent === "agy") console.log(`  ${c.yellow}!${c.reset} ${AGY_NOTE}`);
  if (plan.scheduler === "systemd")
    console.log("  It runs while you are signed in; `loginctl enable-linger` keeps it running.");
  return true;
}

/** Codex's own clone, made from the checkout on this disk. Null, or why it could not be made. */
async function workFolder(
  paths: WorkerPaths,
  state: WorkerState,
  url: string,
  env: NodeJS.ProcessEnv,
): Promise<string | null> {
  if (agentFolder(paths, state.agent) === paths.checkout || existsSync(paths.work)) return null;
  for (const args of [
    ["clone", "--quiet", paths.checkout, paths.work],
    ["-C", paths.work, "remote", "set-url", "origin", url],
  ]) {
    const r = await execFileNoThrow("git", args, { env, timeout: 600_000 });
    if (!r.ok) return `the work folder: ${r.stderr.trim()}`;
  }
  return null;
}

async function crontab(): Promise<string | null> {
  const r = await execFileNoThrow("crontab", ["-l"]);
  if (r.ok) return r.stdout;
  return /no crontab/i.test(r.stderr) ? "" : null; // an unreadable crontab is never replaced
}

async function runSteps(steps: Step[]): Promise<string | null> {
  for (const step of steps) {
    const r = await execFileNoThrow(step.file, step.args);
    if (!r.ok && !step.optional) return `${shown(step)}: ${(r.stderr || r.stdout).trim()}`;
  }
  return null;
}

async function start(plan: Plan, id: string): Promise<boolean> {
  if (plan.scheduler === "cron") {
    const current = await crontab();
    if (current === null) return fail("your crontab cannot be read, so it was not changed");
    const line = cronEntry({ id, command: workerCommand(id) });
    plan.files[0]!.content = editCrontab(current, id, line);
  }
  for (const file of plan.files) {
    mkdirSync(dirname(file.path), { recursive: true });
    writeFileSync(file.path, file.content, { encoding: file.encoding, mode: 0o600 });
  }
  const error = await runSteps(plan.start);
  if (error === null) return true;
  if (plan.scheduler !== "cron") {
    await runSteps(plan.stop);
    for (const file of plan.files) rmSync(file.path, { force: true });
  }
  return fail(`the schedule was not started and is removed again: ${error}`);
}

// ── remove, status, run ────────────────────────────────────────────────────

/** Takes away the schedule and its record. The checkout can hold an agent's unpushed work. */
async function remove(agents: WorkerAgent[]): Promise<boolean> {
  const from = await origin();
  if (!from) return fail("run this in a clone of the GitHub repository the worker is for");
  let ok = true;
  for (const agent of agents) {
    const id = workerId(from.repo, agent);
    const paths = workerPaths(homedir(), id);
    const state = readState(paths);
    if (!state) {
      console.log(`  ${c.dim}${agent}: not installed for ${from.repo}${c.reset}`);
      continue;
    }
    ok = (await removeOne(planFor(state.scheduler, id), id, paths)) && ok;
  }
  return ok;
}

async function removeOne(plan: Plan, id: string, paths: WorkerPaths): Promise<boolean> {
  if (plan.scheduler === "cron") {
    const current = await crontab();
    if (current === null) return fail("your crontab cannot be read, so it was not changed");
    writePrivate(plan.files[0]!.path, editCrontab(current, id, null));
  }
  const error = await runSteps(plan.stop);
  const loaded =
    plan.scheduler !== "cron" && (await execFileNoThrow(plan.query.file, plan.query.args)).ok;
  if (error || loaded) return fail(`the schedule is still there: ${error ?? shown(plan.query)}`);
  for (const file of plan.files) rmSync(file.path, { force: true });
  if (plan.scheduler === "systemd") await runSteps(plan.start.slice(0, 1));
  rmSync(paths.state, { force: true });
  rmSync(paths.lock, { force: true });
  console.log(`${c.green}✓${c.reset} removed the schedule ${id}`);
  console.log(`  ${c.dim}its checkout and log stay, delete them yourself: ${paths.dir}${c.reset}`);
  return true;
}

interface StatusRow {
  repo: string;
  agent: string;
  scheduler: string;
  scheduled: boolean;
  lastRun: string | null;
  lastResult: string | null;
  /** Why the next run would be refused, read now; null when it may start. */
  blocked: string | null;
  log: string;
}

async function statusRow(id: string): Promise<StatusRow | null> {
  const paths = workerPaths(homedir(), id);
  const state = readState(paths);
  if (!state) return null;
  const { query, scheduler: system } = planFor(state.scheduler, id);
  const r = await execFileNoThrow(query.file, query.args);
  const last = readLast(paths);
  return {
    repo: state.repo,
    agent: state.agent,
    scheduler: system,
    scheduled: r.ok && (system !== "cron" || editCrontab(r.stdout, id, null) !== r.stdout),
    lastRun: last?.at ?? null,
    lastResult: last ? `${last.result}: ${last.detail}` : null,
    blocked:
      (await checkoutProblem(paths.checkout, state, workerEnv(state))) ?? gatesReady(paths, state),
    log: paths.log,
  };
}

function printRow(r: StatusRow): void {
  const mark = r.scheduled ? `${c.green}✓ installed${c.reset}` : `${c.red}✗ not loaded${c.reset}`;
  console.log(`${c.bold}${r.agent}${c.reset} ${r.repo}  ${mark} (${r.scheduler})`);
  if (r.blocked) console.log(`  ${c.red}✗ does not start${c.reset}: ${r.blocked}`);
  else console.log("  gates:       wired for this agent in its checkout");
  if (r.agent === "agy") console.log(`  ${c.dim}${AGY_NOTE}${c.reset}`);
  console.log(`  last run:    ${r.lastRun ?? "none yet"}`);
  const same = r.blocked !== null && r.lastResult === `refused: ${r.blocked}`;
  console.log(`  last result: ${same ? "refused, for that reason" : (r.lastResult ?? "-")}`);
  if (r.scheduled && r.lastRun && Date.now() - Date.parse(r.lastRun) > QUIET_MS)
    console.log(
      `  ${c.yellow}! no run has finished for over an hour: was the computer asleep, or did node or kit move? Installing again records where they are.${c.reset}`,
    );
  console.log(`  log:         ${r.log}`);
}

async function status(): Promise<boolean> {
  const root = workersRoot(homedir());
  const ids = existsSync(root) ? readdirSync(root).sort() : [];
  const rows = (await Promise.all(ids.map(statusRow))).filter((r) => r !== null);
  if (hasFlag(process.argv, "--json")) {
    console.log(JSON.stringify({ workers: rows }, null, 2));
    return true;
  }
  if (rows.length === 0)
    console.log("not installed: no pull request worker is scheduled on this computer");
  for (const r of rows) printRow(r);
  return true;
}

async function run(id: string): Promise<boolean> {
  if (detectAgentSession(process.env)) return fail("an agent does not start a worker");
  const known = /^[a-z0-9-]{1,80}$/.test(id) && WORKER_AGENTS.some((a) => id.endsWith(`-${a}`));
  const paths = workerPaths(homedir(), id);
  const state = known ? readState(paths) : null;
  if (!state || workerId(state.repo, state.agent) !== id) return fail(`no installed worker ${id}`);
  const last = await runWorker(paths, state);
  if (last === null) console.log("another run is in progress");
  else console.log(`${last.result}: ${last.detail}`);
  if (last && last.result !== "ok") process.exitCode = 1;
  return true;
}
