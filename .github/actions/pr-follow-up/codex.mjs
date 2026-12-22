// One Codex repair, from a claimed request to a pushed commit. Codex edits files and nothing else:
// its sandbox has no network and cannot write `.git`. This script, outside the sandbox, takes the
// result as a git tree, refuses what a person must decide, runs the checks, and pushes.
//
// Folders beside the trusted checkout (`kit pr-worker` makes `work`):
//   checkout  the default branch: this script, the rules, the kit checks, node_modules. The sandbox
//             cannot write it, and nothing from a pull request branch is ever put or run in it;
//   work      where Codex edits, with the gates that the person trusted in Codex;
//   check     the tree that would be pushed, in a folder that Codex never had;
//   tmp       temporary files of sandboxed commands, emptied before each repair;
//   own       temporary files and npm cache of what runs outside, which the sandbox cannot write.
//
// Two kinds of checks. kit's own secret scan and ADR check only read the tree, so they run here. Build,
// format, lint and tests run code from the branch, so they run in `codex sandbox` (sandbox.mjs). What
// needs network does not run at all; the comment names it, and CI runs it after the push.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { closed, plainEnv, sandboxed, sandboxProblem } from "./sandbox.mjs";
import * as tree from "./tree.mjs";

const AGENT_MS = 30 * 60_000;
const CHECKS_MS = 20 * 60_000; // with the agent, under the hour after which a claim expires
const GATES = [".codex", ".agents", ".claude/settings.local.json", ".claude/.kit-gates-installed"];
/**
 * Files that start code, steer an agent or change what gets installed when a person, their editor or
 * another agent opens the branch. At any depth and in any letter case, because agents and tools read
 * them from subfolders and a Mac opens `agents.md` as `AGENTS.md`.
 *
 * Every name that starts with a dot is one: agent folders, editors, dev containers, hooks, git
 * settings, workflows, version managers and package manager settings all live there, and so will the
 * next one. The rest is named here. A test holds this against kit's own table of what each agent
 * reads (src/utils/harness-paths.ts), so a new agent there fails until it is held here.
 */
const HANDED = [
  /(?:^|\/)\.[^/]/,
  /(?:^|\/)(?:agents|claude|gemini|copilot|codex|conventions)(?:\.[\w-]+)?\.md$/,
  /(?:^|\/)(?:opencode|mcp|mcp_config|kilo|crush)\.jsonc?$/,
  /(?:^|\/)(?:mise(?:\.[\w-]+)*\.toml|lefthook[^/]*\.ya?ml|action\.ya?ml|justfile|makefile)$/,
  /(?:^|\/)(?:package|npm-shrinkwrap|package-lock)\.json$/,
  /(?:^|\/)(?:pnpm-(?:lock|workspace)\.yaml|yarn\.lock|bun\.lockb?)$/,
];
export const handedOver = (path) => HANDED.some((rule) => rule.test(path.toLowerCase()));

/** A repair that a person must finish. */
export class Handover extends tree.Stopped {}

/** Text from a branch, as data for a comment: short, one line, no control, markup or mention. */
export function asData(text, max = 120) {
  const plain = String(text)
    .replace(/[\p{C}\p{Zl}\p{Zp}]/gu, " ")
    .replace(/[@<>`[\]]/g, "·");
  return plain.length > max ? `${plain.slice(0, max)}…` : plain;
}
const listed = (paths) =>
  paths
    .slice(0, 5)
    .map((p) => `\`${asData(p)}\``)
    .join(", ") + (paths.length > 5 ? ` and ${paths.length - 5} more` : "");

function folders(checkout) {
  const base = dirname(checkout);
  const at = (name) => join(base, name);
  return {
    checkout,
    work: at("work"),
    check: at("check"),
    tmp: at("tmp"),
    own: at("own"),
    outside: at(".probe"),
  };
}

/** The installed kit that started this worker: its checks, and its reading of protected paths. */
async function installedKit(env) {
  const cli = env.KIT_PR_WORKER_CLI && realpathSync(env.KIT_PR_WORKER_CLI);
  if (!cli)
    throw new tree.Stopped(
      "start Codex repairs with `kit pr-worker`: it names the kit that checks",
    );
  const module = (name) => import(pathToFileURL(join(dirname(cli), name)).href);
  const paths = await module("review-protected-paths.js");
  const wide = await module("review-protected-paths-wide.js");
  return { cli, paths, wide };
}

/** Everything that must hold before a repair is claimed; a refusal here uses up no attempt. */
export async function openDesk(checkout = process.cwd(), env = process.env) {
  const at = folders(realpathSync(checkout));
  const kit = await installedKit(env);
  // This empties and removes folders beside the checkout, so it runs only where kit made them.
  if (basename(at.checkout) !== "checkout" || !existsSync(join(at.checkout, "..", "worker.json"))) {
    throw new tree.Stopped("this is not a folder that `kit pr-worker install codex` made");
  }
  if (!existsSync(join(at.work, ".git"))) {
    throw new tree.Stopped(
      "the Codex work folder is missing: run `kit pr-worker install codex` again",
    );
  }
  rmSync(at.tmp, { recursive: true, force: true });
  for (const dir of [at.tmp, at.own]) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const plain = plainEnv(at.tmp, env);
  const problem = sandboxProblem(at.work, at.outside, at.tmp, plain);
  if (problem) throw new tree.Stopped(problem);
  const config = JSON.parse(
    readFileSync(join(dirname(fileURLToPath(import.meta.url)), "checks.json"), "utf8"),
  );
  const ownEnv = plainEnv(at.own, env);
  installModules(at, ownEnv);
  return { at, kit, config, env: plain, ownEnv };
}

/** The default branch's own dependencies, without their install scripts, in the trusted checkout. */
function installModules({ checkout }, env) {
  // npm reads the first of these that is there.
  const locks = ["npm-shrinkwrap.json", "package-lock.json"].map((n) =>
    contents(join(checkout, n)),
  );
  const lock = locks[0] ?? locks[1];
  if (lock === null) return;
  const stamp = join(dirname(checkout), "modules.sha256");
  const hash = createHash("sha256").update(lock).digest("hex");
  if (contents(stamp) === hash && existsSync(join(checkout, "node_modules"))) return;
  const args = ["ci", "--ignore-scripts", "--no-audit", "--no-fund"];
  const stdio = ["ignore", "inherit", "inherit"];
  const result = spawnSync("npm", args, { cwd: checkout, env, stdio, timeout: 10 * 60_000 });
  if (result.status !== 0) throw new tree.Stopped("npm ci failed in the trusted checkout");
  const next = join(mkdtempSync(join(env.TMPDIR, "stamp-")), "sha256");
  writeFileSync(next, hash, { flag: "wx" });
  renameSync(next, stamp);
}

/** A file's text, or null when there is none. One read, so nothing changes between look and use. */
function contents(path) {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

/** A link to the trusted checkout's modules: the sandbox reads through it and cannot write there. */
function linkModules({ checkout }, dir) {
  const link = join(dir, "node_modules");
  const target = join(checkout, "node_modules");
  rmSync(link, { recursive: true, force: true });
  if (existsSync(target)) symlinkSync(target, link);
}

function prepare(desk, task) {
  const { at } = desk;
  const git = tree.gitIn(at.work);
  tree.gitIn(at.work, { remote: true })("fetch", "--quiet", "origin", task.head, task.base);
  writeFileSync(
    join(at.work, ".git", "info", "exclude"),
    [...GATES, "node_modules"].map((path) => `/${path}\n`).join(""),
  );
  tree.checkout(at.work, task.head, GATES);
  const conflicts = task.reason === "ci" ? [] : tree.startMerge(at.work, task.base);
  linkModules(at, at.work);
  const before = tree.snapshot(at.work, at.work);
  if (task.reason === "ci" && before !== git("rev-parse", `${task.head}^{tree}`)) {
    throw new tree.Stopped("the branch does not check out as it was committed");
  }
  return { before, conflicts, config: readFileSync(join(at.work, ".git", "config"), "utf8") };
}

function runAgent(desk, prompt) {
  const { at, env } = desk;
  const args = ["exec", "--sandbox", "workspace-write", ...closed([at.tmp]), prompt];
  const stdio = ["ignore", "inherit", "inherit"];
  const result = spawnSync("codex", args, { cwd: at.work, env, stdio, timeout: AGENT_MS });
  if (result.status !== 0) throw new tree.Stopped("codex did not complete the repair");
}

/** What a person must decide in this list of changed paths, or nothing. */
function protectedPaths(desk, changed) {
  const { paths, wide } = desk.kit;
  const rules = paths.loadProtectedPathRules(desk.at.checkout);
  const spelled = (path) => [path, path.toLowerCase()]; // the owner's Mac reads both as one file
  const isProtected = (path) =>
    handedOver(path) || paths.classifyProtectedPaths(spelled(path), rules).length > 0;
  const counts = existsSync(join(desk.at.checkout, "src"))
    ? wide.importerCounts(desk.at.checkout)
    : new Map();
  const isWide = (path) => wide.widePaths(spelled(path), counts).length > 0;
  return changed.filter((path) => isProtected(path) || isWide(path));
}

function refuseProtected(desk, changed) {
  const hit = protectedPaths(desk, changed);
  if (hit.length > 0) {
    throw new Handover(`The repair needs a protected or widely used file: ${listed(hit)}.`);
  }
}

/** The tree that Codex left, or a refusal. */
function collect(desk, task, start) {
  const { at, config } = desk;
  if (readFileSync(join(at.work, ".git", "config"), "utf8") !== start.config) {
    throw new Handover("The git configuration of the work folder changed during the repair.");
  }
  const after = tree.snapshot(at.work, at.work);
  const merge = task.reason !== "ci";
  if (after === start.before && (!merge || start.conflicts.length > 0)) {
    throw new tree.Stopped("the agent changed nothing");
  }
  refuseProtected(
    desk,
    tree.changes(at.work, start.before, after).map((c) => c.path),
  );
  const stray = tree.strayEntries(at.work, after);
  if (stray.length > 0) throw new Handover(`The tree holds ${listed(stray)}.`);
  const left = tree.markers(at.work, tree.changes(at.work, `${task.head}^{tree}`, after));
  if (left.length > 0) throw new tree.Stopped(`conflict markers are left in ${listed(left)}`);
  const id = (from, path) => {
    const line = tree.gitIn(at.work)("ls-tree", from, "--", path);
    return line.split(/\s/)[2];
  };
  const trusted = tree.gitIn(at.checkout)("rev-parse", "HEAD");
  tree.gitIn(at.work, { remote: true })("fetch", "--quiet", "origin", trusted);
  const differs = [...config.same, ".codex", ".agents"].filter(
    (path) => id(after, path) !== id(trusted, path),
  );
  if (differs.length > 0) {
    throw new Handover(`The branch does not have the default branch's ${listed(differs)}.`);
  }
  return after;
}

/** The built test files next to the changed sources. */
function testsOf(dir, changed, { source, built }) {
  const tests = changed
    .filter((path) => path.startsWith(source) && path.endsWith(".ts"))
    .map((path) => path.replace(/(?:\.test)?\.ts$/, ".test.ts"))
    .filter((path) => existsSync(join(dir, path)));
  return [...new Set(tests)].map((path) => path.replace(source, built).replace(/\.ts$/, ".js"));
}

function step(name, command, options) {
  console.log(`[kit] check: ${name}`);
  const result = spawnSync(command[0], command.slice(1), options);
  if (result.stdout) console.log(asData(result.stdout, 2000));
  if (result.status !== 0)
    throw new tree.Stopped(`the check "${name}" failed; its output is in the worker log`);
  return result;
}

/** Runs every check on exactly `after`; returns the names of those that ran and did not. */
function runChecks(desk, task, after) {
  const { at, kit, config, env, ownEnv } = desk;
  tree.checkFolder(at.work, at.check, task.head, after);
  linkModules(at, at.check);
  const changed = tree
    .gitIn(at.check)("diff", "--cached", "--name-only", "-z")
    .split("\0")
    .filter(Boolean);
  if (changed.length === 0) throw new tree.Stopped("the check folder shows no change");
  const own = { cwd: at.check, env: ownEnv, timeout: CHECKS_MS, encoding: "utf8" };
  const scan = step(
    "secret scan",
    [process.execPath, kit.cli, "security", "scan-staged", "--json"],
    own,
  );
  const seen = JSON.parse(scan.stdout);
  if (seen.ok !== true || seen.gaps?.length !== 0) {
    throw new tree.Stopped('the check "secret scan" failed');
  }
  step("ADR check", [process.execPath, kit.cli, "adr", "check"], own);
  const ran = ["secret scan", "ADR check"];
  const skipped = [];
  const until = Date.now() + CHECKS_MS;
  for (const check of config.sandboxed) {
    const files = check.tests ? testsOf(at.check, changed, check.tests) : [];
    if (check.tests && files.length === 0) {
      skipped.push(`${check.name} (none lies next to the change)`);
      continue;
    }
    const [program, ...args] = check.run;
    const command = [program === "node" ? process.execPath : program, ...args, ...files];
    const timeout = Math.max(1, until - Date.now());
    const stdio = ["ignore", "inherit", "inherit"];
    step(check.name, sandboxed(at.tmp, command), { cwd: at.check, env, stdio, timeout });
    ran.push(check.name);
  }
  // The commit is made from `after`, which no check can change. This asks that they saw all of it.
  if (tree.snapshot(at.work, at.check) !== after) {
    throw new tree.Stopped("the checks changed the files they checked");
  }
  return { ran, skipped };
}

const DONE = {
  ci: "fix: repair the failing checks",
  conflict: "Merge the default branch and resolve the conflicts",
  behind: "Merge the default branch",
};

/**
 * Repair, check and push. `stillOurs` asks GitHub again, after the checks, whether the pull request
 * is still open, in this repository, assigned to Codex and at the claimed head.
 */
export function repair(desk, { task, branch, prompt, stillOurs }) {
  const { at, config } = desk;
  try {
    const start = prepare(desk, task);
    refuseProtected(desk, start.conflicts);
    if (task.reason === "ci" || start.conflicts.length > 0) runAgent(desk, prompt);
    const after = collect(desk, task, start);
    const parents = task.reason === "ci" ? [task.head] : [task.head, task.base];
    const message = `${DONE[task.reason]}\n\nCo-Authored-By: Codex <noreply@openai.com>`;
    const sha = tree.commit(at.work, after, parents, message);
    // The next repair cleans the work folder; this keeps an unpushed one for the person.
    tree.gitIn(at.work)("update-ref", `refs/kit/attempts/${sha}`, sha);
    const { ran, skipped } = runChecks(desk, task, after);
    if (!stillOurs())
      throw new tree.Stopped("the pull request changed during the repair, so nothing was pushed");
    tree.push(at.work, sha, branch, task.head);
    return (
      `kit's script pushed ${sha.slice(0, 12)}, written by Codex without network or git access. ` +
      `Passed here before the push: ${ran.join(", ")}. ` +
      `Not run here, so CI decides: ${[...skipped, ...config.ci].join(", ")}.`
    );
  } finally {
    tree.dropFolder(at.work, at.check);
  }
}
