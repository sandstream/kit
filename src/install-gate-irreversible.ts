/**
 * Shell commands that cannot be undone.
 *
 * `gate-bash` passed every one of these: a force push or a push to the default branch, `git reset
 * --hard`, `git clean -fdx`, dropping a stash, discarding the whole working tree, `git branch -D`,
 * `git worktree remove --force`, a recursive delete of `.git`, `/`, `~`, `.` or `..`, a
 * production deploy and a package publish. Cloud deletions (`aws s3 rb`, `sam delete`, …) and
 * `terraform apply|destroy -auto-approve` are read in `install-gate-cloud`.
 * The owner chose the strict option: an agent does not run them. The gate names the command and
 * the class, and the agent's own safe next step where one exists (a push to the default branch:
 * push a branch and open a pull request; `src/install-gate-next-step.ts`); only where none exists
 * does it ask the agent to hand the command to the person.
 *
 * A push with no refspec (`git push`, `git push origin`) or with `HEAD`/`@` names no branch in the
 * text; given the command's directory, the branch is read from the repository there
 * (`install-gate-push-target`), and a push that updates `main`/`master` is refused like
 * `git push origin main`. A repository whose branch cannot be read refuses it too (fail-closed).
 *
 * `git stash` that writes or applies the stash is refused where the repository has more than one
 * worktree, since they all share `refs/stash` (`install-gate-stash`).
 *
 * Allowed on purpose: `git push origin <feature-branch>` (how agents deliver work), a bare
 * `git push` on a feature branch, deleting build output (`rm -rf dist node_modules`),
 * `git restore --staged .`, dry runs, among them `git push --dry-run` (or `-n`) with `--force`, a
 * `+refspec` or the default branch, since a dry run sends nothing to the remote.
 *
 * Read without execution, like `install-gate-hooks`. Quoted text is data unless a shell runs it
 * (`sh -c '…'`, `$(…)`), which is read again, to a bounded depth.
 */
import {
  bin,
  GIT_VALUE_OPTIONS,
  gitHookBypass,
  hookBypassReason,
  MAX_DEPTH,
  SHELLS,
  WRAPPERS,
} from "./install-gate-hooks.js";
import {
  ALL_BRANCHES,
  DEFAULT_BRANCHES,
  defaultBranchPushed,
  followCd,
  gitDirs,
  type PushDirs,
  UNREADABLE,
} from "./install-gate-push-target.js";
import { CLOUD_CLIS, cloudIrreversible } from "./install-gate-cloud.js";
import { installScriptBypass, installScriptBypassReason } from "./install-gate-scripts.js";
import { sharedStash } from "./install-gate-stash.js";
import { resolve } from "node:path";
import { NEXT_STEPS, type Refusal, type RefusalClass } from "./install-gate-next-step.js";
import {
  shellSegments,
  shellWords,
  shellWordValue,
  substitutionBodies,
} from "./install-gate-words.js";

/** What was caught: the command class, the command as the refusal names it, and its own refusal. */
export interface Irreversible {
  kind: RefusalClass;
  named: string;
  reason?: string;
}

type Check = (args: string[]) => Irreversible | null;

const FORCE_PUSH = "force push";
const DEFAULT_PUSH = "push to the default branch";
const UNREAD_PUSH = "push whose target branch cannot be read";
const DISCARD = "discards uncommitted work";
const DEPLOY = "production deploy";
const PREVIEW = "deploy (preview)";
const PUBLISH = "package publish";
const DELETE = "recursive delete of what cannot be rebuilt";

// Pathspecs that name the whole working tree.
const WHOLE_TREE = new Set([".", "./", "*", "./*", ":", ":/", ":/*", ":(top)"]);
// Targets a recursive delete may not touch. `.git` anywhere is matched by its base name.
const PROTECTED = new Set(["/", "/*", "~", "~/*", "$HOME", "${HOME}", ".", "..", "*", ".*"]);
const WINDOWS_REMOVERS = new Set(["remove-item", "ri", "del", "erase", "rd", "rmdir"]);
const RUNNERS = new Set(["npx", "bunx", "pnpx"]);
const RUNNER_SUBCOMMANDS = new Set(["dlx", "exec", "x"]);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
const KEYWORDS = new Set(["if", "then", "else", "elif", "do", "while", "until", "!", "{", "("]);
const PUSH_VALUE_OPTIONS = new Set(["--repo", "--receive-pack", "--exec", "--push-option", "-o"]);

const hit = (kind: RefusalClass, named: string): Irreversible => ({ kind, named });

/** A preview can be deleted, so its refusal says it leaves the machine, not that it is final. */
function previewReason(named: string): string {
  return (
    `leaves the machine: ${PREVIEW} (${named}). Ask the person to run it themselves; a preview ` +
    "deploy publishes the build at a URL outside the machine, and an agent does not run it (fail-closed)"
  );
}

/** Arguments before `--`. */
function options(args: string[]): string[] {
  const end = args.indexOf("--");
  return end < 0 ? args : args.slice(0, end);
}

/** Non-option arguments; everything after `--` is one. */
function positionals(args: string[]): string[] {
  const end = args.indexOf("--");
  const before = (end < 0 ? args : args.slice(0, end)).filter((a) => !a.startsWith("-"));
  return end < 0 ? before : [...before, ...args.slice(end + 1)];
}

/** A long option or a prefix of it that git would accept (`--forc`), with or without `=value`. */
function isLong(token: string, name: string, min: number): boolean {
  const key = token.split("=")[0]!;
  return key.length >= min && name.startsWith(key);
}

/** A short-option cluster (`-fdx`) holding one of `letters` before any letter that takes a value. */
function clusterHas(token: string, letters: string, valueLetters = ""): boolean {
  if (!/^-[A-Za-z0-9]+$/.test(token)) return false;
  for (const letter of token.slice(1)) {
    if (letters.includes(letter)) return true;
    if (valueLetters.includes(letter)) return false;
  }
  return false;
}

// Push options whose value may be the next word, with the shortest prefix git accepts for each.
const PUSH_LONG_VALUES: Array<[string, number]> = [
  ["--repo", 5],
  ["--receive-pack", 6],
  ["--exec", 4],
  ["--push-option", 4],
  ["--recurse-submodules", 6],
];

/** The next word is this option's value: `--repo x`, `--push-opt x`, `-o x`, `-fo x`. */
function pushTakesValue(token: string): boolean {
  if (/^-[A-Za-z0-9]+$/.test(token)) return token.indexOf("o") === token.length - 1;
  if (!token.startsWith("--") || token.includes("=")) return false;
  return PUSH_LONG_VALUES.some(([name, min]) => isLong(token, name, min));
}

/** `--no-dry-run` or any prefix of it git might accept (`--no-dr`, `--no-`): it can undo a dry run. */
const undoesDryRun = (token: string) =>
  token.startsWith("--no-") && "--no-dry-run".startsWith(token.split("=")[0]!);

/** Only the exact `--dry-run` or a short cluster holding `n` counts; an abbreviation does not. */
const dryRunFlag = (token: string) => token === "--dry-run" || clusterHas(token, "n", "o");

/** `--` or `--end-of-options` (or a prefix of it): no option follows. */
const endsOptions = (token: string) =>
  token === "--" || (token.length >= 5 && "--end-of-options".startsWith(token));

/**
 * The push's own options make it a dry run, which sends nothing to the remote. Read as git reads
 * them, up to the end of options and skipping option values. Fail-closed: a dry-run flag counts
 * only before the first positional, and any option that could undo the dry run (`--no-dry-run` or
 * a prefix of it) cancels the exemption wherever it stands.
 */
function pushDryRun(args: string[]): boolean {
  let dry = false;
  let positional = false;
  for (let i = 0; i < args.length && !endsOptions(args[i]!); i++) {
    const a = args[i]!;
    if (undoesDryRun(a)) return false;
    positional ||= !a.startsWith("-");
    dry ||= !positional && dryRunFlag(a);
    if (pushTakesValue(a)) i++;
  }
  return dry;
}

// Shell text that could change what a word is or what `git` runs: quoting, escapes, expansion,
// globs and braces, and redefining `git` (function, alias, `hash`, `PATH`, `GIT_*` environment).
const NOT_PLAIN = /[$`'"\\{}*?[\]]/;
const SHADOWS_GIT = /\bgit\s*\(|\bfunction\s+git\b|\balias\b|\bhash\b|\bPATH=|\bGIT_\w*=/;

// The whole command is one `git` command of plain words: no operator, separator, newline,
// subshell, redirection, comment, quoting or expansion. Only such a command earns the exemption.
const SINGLE_GIT = /^[ \t]*git([ \t]+[A-Za-z0-9_./:@+=,%^~-]+)+[ \t]*$/;

/** A dry-run exemption is read only from a single plain `git` command where `git` is git. */
const dryRunReadable = (texts: string[]) =>
  SINGLE_GIT.test(texts[0] ?? "") && !texts.some((t) => SHADOWS_GIT.test(t));

function pushOption(token: string): Irreversible | null {
  if (isLong(token, "--force-with-lease", 9)) return hit(FORCE_PUSH, "git push --force-with-lease");
  if (token === "--force" || isLong(token, "--force", 5) || clusterHas(token, "f", "o"))
    return hit(FORCE_PUSH, "git push --force");
  if (isLong(token, "--mirror", 4)) return hit(FORCE_PUSH, "git push --mirror");
  if (token === "--all" || token === "--branches")
    return hit(DEFAULT_PUSH, `git push ${token} (includes the default branch)`);
  return null;
}

/** `+ref` forces; `src:main`, `HEAD:refs/heads/main` and `main` target the default branch. */
function pushRefspec(spec: string): Irreversible | null {
  if (spec.startsWith("+")) return hit(FORCE_PUSH, `git push +${spec.slice(1)}`);
  const target = spec.slice(spec.lastIndexOf(":") + 1).replace(/^refs\/heads\//, "");
  return DEFAULT_BRANCHES.has(target) ? hit(DEFAULT_PUSH, `git push to ${target}`) : null;
}

/** A push with no refspec, or with `HEAD`/`@`: the target is the branch checked out in `dirs`. */
function implicitPush(specs: string[], args: string[], dirs?: PushDirs): Irreversible | null {
  const head = specs.find((s) => s === "HEAD" || s === "@");
  if (!dirs || (specs.length > 0 && !head) || (specs.length === 0 && args.includes("--tags")))
    return null;
  const found = defaultBranchPushed(dirs, head ? "head" : "none");
  const how = head ? `git push ${head}` : "git push with no refspec";
  if (found === UNREADABLE) return hit(UNREAD_PUSH, `${how}: the current branch could not be read`);
  if (found === ALL_BRANCHES) return hit(DEFAULT_PUSH, `${how} to every matching branch`);
  return found ? hit(DEFAULT_PUSH, `${how} to ${found}`) : null;
}

function gitPush(args: string[], dirs?: PushDirs, dryOk = false): Irreversible | null {
  if (dryOk && pushDryRun(args)) return null;
  const refs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") {
      refs.push(...args.slice(i + 1));
      break;
    }
    if (!a.startsWith("-")) refs.push(a);
    const found = a.startsWith("-") ? pushOption(a) : null;
    if (found) return found;
    if (PUSH_VALUE_OPTIONS.has(a)) i++;
  }
  // The first positional is the remote; the rest are refspecs.
  for (const spec of refs.slice(1)) {
    const found = pushRefspec(spec);
    if (found) return found;
  }
  return implicitPush(refs.slice(1), args, dirs);
}

function gitReset(args: string[]): Irreversible | null {
  return options(args).some((a) => isLong(a, "--hard", 4))
    ? hit(DISCARD, "git reset --hard")
    : null;
}

function gitClean(args: string[]): Irreversible | null {
  const opts = options(args);
  const dryRun = opts.some((a) => isLong(a, "--dry-run", 4) || clusterHas(a, "n", "e"));
  const removes = opts.some((a) => a === "--force" || clusterHas(a, "fxXd", "e"));
  return removes && !dryRun ? hit("deletes untracked files", "git clean -f") : null;
}

function gitStash(args: string[]): Irreversible | null {
  const action = positionals(args)[0] ?? "";
  return action === "drop" || action === "clear"
    ? hit("deletes stashed work", `git stash ${action}`)
    : null;
}

function wholeTree(args: string[]): string | undefined {
  return positionals(args).find((a) => WHOLE_TREE.has(a));
}

function gitCheckout(args: string[]): Irreversible | null {
  if (options(args).some((a) => a === "--force" || clusterHas(a, "f", "bB")))
    return hit(DISCARD, "git checkout --force");
  const path = wholeTree(args);
  return path ? hit(DISCARD, `git checkout -- ${path}`) : null;
}

function gitRestore(args: string[]): Irreversible | null {
  const opts = options(args);
  const staged = opts.some((a) => a === "--staged" || clusterHas(a, "S", "s"));
  const worktree = opts.some((a) => a === "--worktree" || clusterHas(a, "W", "s"));
  if (staged && !worktree) return null; // only unstages: the work stays in the tree
  const path = wholeTree(args);
  return path ? hit(DISCARD, `git restore ${path}`) : null;
}

function gitSwitch(args: string[]): Irreversible | null {
  const discards = options(args).some(
    (a) => a === "--discard-changes" || a === "--force" || clusterHas(a, "f", "cC"),
  );
  return discards ? hit(DISCARD, "git switch --discard-changes") : null;
}

function gitBranch(args: string[]): Irreversible | null {
  const opts = options(args);
  if (opts.some((a) => clusterHas(a, "D")))
    return hit("deletes an unmerged branch", "git branch -D");
  const deletes = opts.some((a) => a === "--delete" || clusterHas(a, "d"));
  const force = opts.some((a) => a === "--force" || clusterHas(a, "f"));
  return deletes && force ? hit("deletes an unmerged branch", "git branch --delete --force") : null;
}

/**
 * `git worktree remove --force` (or `-f`) deletes a worktree that holds uncommitted changes or
 * untracked files; without it git refuses a dirty worktree, so the plain form stays allowed.
 * `git worktree prune` only drops the records of worktrees whose directories are already gone.
 */
function gitWorktree(args: string[]): Irreversible | null {
  const [action] = positionals(args);
  const force = options(args).some((a) => isLong(a, "--force", 3) || clusterHas(a, "f"));
  return action === "remove" && force ? hit(DISCARD, "git worktree remove --force") : null;
}

const GIT_CHECKS = new Map<string, Check>([
  ["reset", gitReset],
  ["clean", gitClean],
  ["checkout", gitCheckout],
  ["restore", gitRestore],
  ["switch", gitSwitch],
  ["branch", gitBranch],
  ["worktree", gitWorktree],
]);

function gitIrreversible(args: string[], dirs?: PushDirs, dryOk = false): Irreversible | null {
  let i = 0;
  for (; i < args.length && args[i]!.startsWith("-"); i++) if (GIT_VALUE_OPTIONS.has(args[i]!)) i++;
  if (args[i] === "push") return gitPush(args.slice(i + 1), gitDirs(args.slice(0, i), dirs), dryOk);
  if (args[i] === "stash")
    return (
      gitStash(args.slice(i + 1)) ?? sharedStash(args.slice(i + 1), gitDirs(args.slice(0, i), dirs))
    );
  const check = GIT_CHECKS.get(args[i] ?? "");
  return check ? check(args.slice(i + 1)) : null;
}

/** `/`, `~`, `.`, `..`, or anything named `.git`. Trailing separators and `./` do not change it. */
function protectedTarget(target: string): boolean {
  let path = target.replace(/[\\/]+$/, "") || (target ? "/" : "");
  while (/^\.[\\/]./.test(path)) path = path.slice(2);
  if (PROTECTED.has(path) || /^[A-Za-z]:$/.test(path)) return true;
  return (path.split(/[\\/]/).pop() ?? "").toLowerCase() === ".git";
}

function removal(named: string, recursive: boolean, targets: string[]): Irreversible | null {
  const target = recursive ? targets.find(protectedTarget) : undefined;
  return target ? hit(DELETE, `${named} ${target}`) : null;
}

function rmIrreversible(args: string[], fromStdin = false): Irreversible | null {
  const recursive = options(args).some((a) => a === "--recursive" || clusterHas(a, "rR"));
  if (recursive && fromStdin) return hit(DELETE, "xargs rm -r (stdin targets)");
  return removal("rm -r", recursive, positionals(args));
}

/** PowerShell `Remove-Item -Recurse` (any prefix) and cmd `rmdir /s`. */
function windowsRemove(args: string[], fromStdin = false): Irreversible | null {
  const lower = args.map((a) => a.toLowerCase());
  const recursive = lower.some((a) => a === "/s" || (a.length >= 2 && "-recurse".startsWith(a)));
  if (recursive && fromStdin) return hit(DELETE, "xargs Remove-Item -Recurse (stdin targets)");
  const targets = args.filter((a) => !a.startsWith("-") && !/^\/[A-Za-z]$/.test(a));
  return removal("Remove-Item -Recurse", recursive, targets);
}

const first = (args: string[]) => positionals(args)[0] ?? "";
const dryRun = (args: string[]) => args.includes("--dry-run");

function publishes(tool: string, args: string[]): Irreversible | null {
  const [sub, next] = positionals(args);
  const publish = sub === "publish" || (tool === "yarn" && sub === "npm" && next === "publish");
  return publish && !dryRun(args) ? hit(PUBLISH, `${tool} publish`) : null;
}

const DEPLOYS = new Map<string, Check>([
  ["vercel", vercelDeploy],
  ["fly", (a) => (first(a) === "deploy" ? hit(DEPLOY, "fly deploy") : null)],
  ["flyctl", (a) => (first(a) === "deploy" ? hit(DEPLOY, "flyctl deploy") : null)],
  ["netlify", netlifyDeploy],
  ["wrangler", wranglerDeploy],
  ["railway", (a) => (first(a) === "up" ? hit(DEPLOY, "railway up") : null)],
  ["firebase", (a) => (first(a) === "deploy" ? hit(DEPLOY, "firebase deploy") : null)],
]);

// Vercel subcommands that deploy nothing. Any other first word is the directory to deploy.
const VERCEL_COMMANDS = new Set(
  (
    "alias bisect blob build cache certs dev dns domains env git help init inspect install " +
    "integration link list login logout logs ls mcp microfrontends open project projects " +
    "promote pull remove rm rollback switch target teams telemetry whoami"
  ).split(" "),
);
const VERCEL_VALUES = new Set(
  "-A -b -e -m -S -t -Q --archive --build-env --cwd --env --global-config --local-config --meta --regions --scope --target --team --token".split(
    " ",
  ),
);
const HELP = /^(-h|--help|-v|--version)$/;

/** Vercel's arguments without its options and their values. */
function vercelWords(args: string[]): string[] {
  const words: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (VERCEL_VALUES.has(args[i]!)) i++;
    else if (!args[i]!.startsWith("-")) words.push(args[i]!);
  }
  return words;
}

/** `vercel --target production` or `--target=production`. */
function vercelTarget(args: string[]): string | undefined {
  const at = args.indexOf("--target");
  if (at >= 0) return args[at + 1];
  return args.find((a) => a.startsWith("--target="))?.slice("--target=".length);
}

/**
 * `vercel`, `vercel deploy`, `vercel redeploy` and `vercel <dir>` deploy. Without `--prod` (or
 * `--target production`) the deploy is a preview.
 */
function vercelDeploy(args: string[]): Irreversible | null {
  const sub = vercelWords(args)[0];
  if (args.some((a) => HELP.test(a)) || (sub !== undefined && VERCEL_COMMANDS.has(sub))) {
    return null;
  }
  const prod =
    args.some((x) => /^--prod(uction)?(=true)?$/.test(x)) || vercelTarget(args) === "production";
  return prod ? hit(DEPLOY, "vercel --prod") : hit(PREVIEW, "vercel");
}

/** `netlify deploy` is a draft (preview) deploy unless `--prod` says otherwise. */
function netlifyDeploy(args: string[]): Irreversible | null {
  if (first(args) !== "deploy" || args.some((a) => HELP.test(a))) return null;
  return args.some((x) => /^(--prod(=true)?|-p|--prod-if-unlocked)$/.test(x))
    ? hit(DEPLOY, "netlify deploy --prod")
    : hit(PREVIEW, "netlify deploy");
}

// Pages deploys a branch other than the project's production branch as a preview. kit cannot read
// which branch that is, so only these names, or no branch at all, read as production.
const PRODUCTION_BRANCHES = new Set(["main", "master", "production"]);

/** `wrangler pages deploy --branch <name>` or `--branch=<name>`. */
function pagesBranch(args: string[]): string | undefined {
  const at = args.indexOf("--branch");
  if (at >= 0) return args[at + 1];
  return args.find((a) => a.startsWith("--branch="))?.slice("--branch=".length);
}

function wranglerDeploy(args: string[]): Irreversible | null {
  const words = positionals(args);
  const pages = words[0] === "pages";
  const sub = pages ? words[1] : words[0];
  if ((sub !== "deploy" && sub !== "publish") || dryRun(args)) return null;
  const named = `wrangler ${words.slice(0, pages ? 2 : 1).join(" ")}`;
  const branch = pages ? pagesBranch(args) : undefined;
  if (branch !== undefined && !PRODUCTION_BRANCHES.has(branch)) {
    return hit(PREVIEW, `${named} --branch ${branch}`);
  }
  return hit(DEPLOY, named);
}

const PACKAGE_MANAGERS = new Set(["npm", "pnpm", "yarn", "bun"]);

/** `npm publish`, or `pnpm dlx vercel --prod`: the runner's tail is a command. */
function packageManager(
  tool: string,
  args: string[],
  depth: number,
  dirs?: PushDirs,
): Irreversible | null {
  const sub = first(args);
  if (!RUNNER_SUBCOMMANDS.has(sub)) return publishes(tool, args);
  return depth >= MAX_DEPTH ? null : wrapped(args.slice(args.indexOf(sub) + 1), depth, dirs);
}

/** The command name, without a path, `.exe` or a runner's `@version`. */
function headOf(word: string): string {
  return bin(word).replace(/^([^@]+)@.*$/, "$1");
}

function knownHead(head: string): boolean {
  return (
    head === "git" ||
    head === "rm" ||
    WINDOWS_REMOVERS.has(head) ||
    DEPLOYS.has(head) ||
    PACKAGE_MANAGERS.has(head) ||
    CLOUD_CLIS.has(head) ||
    SHELLS.has(head)
  );
}

/** `sudo -u x git …`, `npx -y vercel --prod`, `cmd /c rmdir /s .git`: read from the command on. */
function wrapped(
  args: string[],
  depth: number,
  dirs?: PushDirs,
  fromStdin = false,
): Irreversible | null {
  const k = args.findIndex((a) => knownHead(headOf(a)));
  return k < 0 ? null : wordsFound(args.slice(k), depth + 1, dirs, false, fromStdin);
}

/** A shell's command string is run: read each multi-word argument as a command. */
function shellString(args: string[], depth: number, dirs?: PushDirs): Irreversible | null {
  for (const arg of args) {
    const found = /\s/.test(arg) ? commandFound(arg, depth + 1, dirs) : null;
    if (found) return found;
  }
  return wrapped(args, depth, dirs);
}

/** `dryOk` only for a command read straight from plain text, never under a wrapper or shell string. */
function wordsFound(
  words: string[],
  depth: number,
  dirs?: PushDirs,
  dryOk = false,
  fromStdin = false,
): Irreversible | null {
  const head = headOf(words[0] ?? "");
  const args = words.slice(1);
  if (head === "git") return gitIrreversible(args, dirs, dryOk);
  if (head === "rm") return rmIrreversible(args, fromStdin);
  if (WINDOWS_REMOVERS.has(head)) return windowsRemove(args, fromStdin);
  const deploy = DEPLOYS.get(head);
  if (deploy) return deploy(args);
  if (PACKAGE_MANAGERS.has(head)) return packageManager(head, args, depth, dirs);
  if (CLOUD_CLIS.has(head)) return cloudIrreversible(head, args);
  return nestedFound(head, args, depth, dirs, fromStdin);
}

/** A wrapper, runner or shell (`xargs` feeds stdin targets): read the command it runs, up to MAX_DEPTH. */
function nestedFound(
  head: string,
  args: string[],
  depth: number,
  dirs: PushDirs | undefined,
  fromStdin: boolean,
): Irreversible | null {
  if (depth >= MAX_DEPTH) return null;
  if (WRAPPERS.has(head) || RUNNERS.has(head))
    return wrapped(args, depth, dirs, fromStdin || head === "xargs");
  return SHELLS.has(head) || head === "eval" ? shellString(args, depth, dirs) : null;
}

/** Grouping characters glued to a word (`(cd x`, `-f)`) are syntax, not part of it. */
export function segmentWords(segment: string): string[] {
  const words = shellWords(segment)
    .map((w) => shellWordValue(w).replace(/^[({]+|[)}]+$/g, ""))
    .filter(Boolean);
  let i = 0;
  while (i < words.length && (ASSIGNMENT.test(words[i]!) || KEYWORDS.has(words[i]!))) i++;
  return words.slice(i);
}

/**
 * `dirs` collects each `cd` as it is read: a later push may run in any of them. `dryOk` is set only
 * at the top level; a segment with quoting or expansion in it never earns the dry-run exemption.
 */
function commandFound(
  command: string,
  depth: number,
  dirs?: PushDirs,
  dryOk = false,
): Irreversible | null {
  for (const segment of shellSegments(command)) {
    const words = segmentWords(segment);
    followCd(dirs, words);
    const found = wordsFound(words, depth, dirs, dryOk && !NOT_PLAIN.test(segment));
    if (found) return found;
  }
  if (depth >= MAX_DEPTH) return null;
  // `$(…)` and backticks run, even inside double quotes.
  for (const inner of substitutionBodies(command)) {
    const found = commandFound(inner, depth + 1, dirs);
    if (found) return found;
  }
  return null;
}

/**
 * The command in `command` that cannot be undone, with its class, or null. Pure, except that with
 * `cwd` a push with no refspec (or with `HEAD`) reads the repository under `cwd` for its branch.
 */
export function irreversibleCommand(
  command: string,
  cwd?: string,
  dryOk = dryRunReadable([command]),
): Irreversible | null {
  if (!command || command.length > 100_000) return null;
  return commandFound(command, 0, cwd === undefined ? undefined : [resolve(cwd)], dryOk);
}

/**
 * The refusal: what was caught and its class. Where the agent has a safe action of its own
 * (`NEXT_STEPS`), `gate-bash` prints it after this reason; only where it has none does the reason
 * send the agent to the person.
 */
export function irreversibleReason(found: Irreversible): string {
  if (found.reason) return found.reason;
  if (found.kind === PREVIEW) return previewReason(found.named);
  const caught = `cannot be undone: ${found.kind} (${found.named})`;
  if ("agent" in NEXT_STEPS[found.kind]) {
    return `${caught}; an agent does not run a command that cannot be undone (fail-closed)`;
  }
  return (
    `${caught}. Ask the person to run it themselves; ` +
    "an agent does not run a command that cannot be undone (fail-closed)"
  );
}

/**
 * The refusals `decideBashGate` makes before any registry request: hook bypasses, then commands
 * that cannot be undone. `heredocs` is the command with data-only here-document bodies removed,
 * and the substitutions they still run.
 */
export function policyRefusal(
  command: string,
  heredocs: { command: string; expansions: string[] },
  cwd?: string,
): Refusal | null {
  const texts = [command, ...heredocs.expansions];
  const grant = texts.map(installScriptBypass).find(Boolean);
  if (grant) return { reason: installScriptBypassReason(grant), refusal: "install-script grant" };
  const bypass = texts.map(gitHookBypass).find(Boolean);
  if (bypass) return { reason: hookBypassReason(bypass), refusal: "git hook bypass" };
  const found = [heredocs.command, ...heredocs.expansions]
    .map((text) => irreversibleCommand(text, cwd, dryRunReadable(texts)))
    .find(Boolean);
  return found ? { reason: irreversibleReason(found), refusal: found.kind } : null;
}
