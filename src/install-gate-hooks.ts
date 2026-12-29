/**
 * Commands that skip the repository's git hooks.
 *
 * kit's commit checks (secret scan, build) run in the git hooks. An agent that commits with
 * `--no-verify`, overrides `core.hooksPath`, sets `HUSKY=0` or deletes a hook file runs none of
 * them, and `gate-bash` passed all of these silently (kit-research
 * `checks-in-harness-hooks-vs-kit`). Skipping the hooks is a person's decision, so the gate names
 * the command and refuses it.
 *
 * Read without execution. Quoted text is data unless a shell runs it (`sh -c '…'`), which is
 * read again, to a bounded depth.
 */
import { nestedBodies } from "./install-gate-shells.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

/**
 * How many carriers inside carriers (`sh -c "sh -c …"`) the readers follow. A command that nests
 * deeper is refused as unreadable (`nestingRefusal`), so no reader's stop here is a pass.
 */
export const MAX_DEPTH = 8;
export const SHELLS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "ash",
  "fish",
  "cmd",
  "powershell",
  "pwsh",
]);
// Subcommands that run a hook and take `--no-verify`.
const VERIFY_SUBCOMMANDS = new Set([
  "commit",
  "push",
  "merge",
  "rebase",
  "am",
  "cherry-pick",
  "revert",
  "pull",
]);
// git's global options that take a separate value.
export const GIT_VALUE_OPTIONS = new Set([
  "-C",
  "-c",
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--exec-path",
  "--config-env",
]);
// commit's short options that take a value, so a later letter in the cluster is that value. `S` and
// `u` take one only in the same word.
const COMMIT_VALUE_SHORTS = new Set(["m", "F", "c", "C", "t"]);
const COMMIT_GLUED_SHORTS = new Set(["S", "u"]);
// Options whose next word is their value: a `--no-verify` there is text, not the option.
const VALUE_OPTIONS: Record<string, ReadonlySet<string>> = {
  commit: new Set(["--message", "--file", "--author", "--date", "--template", "--trailer"]),
  merge: new Set(["-m", "-F", "--file"]),
  push: new Set(["-o", "--push-option"]),
};
const HOOK_FILES = /(^|[\\/])(\.git[\\/]hooks|\.husky)([\\/]|$)/;
const FILE_EDITORS = new Set(["rm", "unlink", "mv", "chmod", "truncate", "shred"]);
/** A path in `.git/hooks`, untracked and unreviewed. `.husky` files are tracked, so writes there pass. */
export const GIT_HOOK_FILES = /(^|[\\/])\.git[\\/]hooks([\\/]|$)/;
// Commands that write onto a file they name: an overwrite skips the hook as a delete does.
const HOOK_WRITERS = new Set(["cp", "install", "ln", "tee", "dd", "sed", "perl"]);

export function bin(word: string): string {
  return (word.split(/[\\/]/).pop() ?? "").replace(/\.exe$/i, "").toLowerCase();
}

const isHooksPathKey = (key: string) => key.toLowerCase() === "core.hookspath";

/** `--no-verify`, or a prefix git would expand to it. */
function isNoVerify(token: string): boolean {
  return token.length >= 6 && "--no-verify".startsWith(token);
}

/**
 * What a cluster of commit's short options does: skips the hooks, or takes the next word as its
 * value. Read letter by letter up to the first that takes a value; what is glued after that letter
 * is the value, whatever it holds (`-anm'feat: x'`).
 */
function commitCluster(token: string): "skips" | "value" | null {
  if (!/^-[A-Za-z]/.test(token)) return null;
  for (let i = 1; i < token.length; i++) {
    const letter = token[i]!;
    if (letter === "n") return "skips";
    if (COMMIT_VALUE_SHORTS.has(letter)) return i === token.length - 1 ? "value" : null;
    if (COMMIT_GLUED_SHORTS.has(letter)) return null;
  }
  return null;
}

/**
 * Subcommands no commit check of kit's hangs on. With the hooks turned off they do less, which is how
 * a repository nobody has read should be cloned. A folder of hooks is still refused: git would run it.
 */
const RUNS_NO_CHECK = new Set(
  "blame cat-file clone diff fetch init log ls-files ls-remote rev-parse show sparse-checkout status".split(
    " ",
  ),
);
const HOOKS_OFF = /^core\.hookspath=(?:\/dev\/null|nul)?$/i;

/** A `core.hooksPath` override among one global option and its value, or null. */
function globalOptionBypass(option: string, value: string): string | null {
  if (option === "-c" && isHooksPathKey(value.split("=")[0]!)) return "git -c core.hooksPath";
  if (/^-c./.test(option) && isHooksPathKey(option.slice(2).split("=")[0]!))
    return "git -c core.hooksPath";
  if (option.startsWith("--config-env") && /core\.hookspath/i.test(`${option} ${value}`))
    return "git --config-env core.hooksPath";
  return null;
}

/** `--no-verify` (or commit's `-n`) among a hook-running subcommand's arguments, or null. */
function noVerifyBypass(sub: string, rest: string[]): string | null {
  for (let j = 0; j < rest.length && rest[j] !== "--"; j++) {
    const a = rest[j]!;
    if (isNoVerify(a)) return `git ${sub} --no-verify`;
    const cluster = sub === "commit" ? commitCluster(a) : null;
    if (cluster === "skips") return "git commit -n (--no-verify)";
    if (cluster === "value" || VALUE_OPTIONS[sub]?.has(a)) j++; // skip the option's value
  }
  return null;
}

/** The global options before git's subcommand: where it stands, and a hooks override it may not have. */
function readGlobals(args: string[]): { at: number; override: string | null } {
  let at = 0;
  let override: string | null = null;
  let off = true;
  for (; at < args.length && args[at]!.startsWith("-"); at++) {
    const [option, value] = [args[at]!, args[at + 1] ?? ""];
    const found = globalOptionBypass(option, value);
    if (found) off &&= HOOKS_OFF.test(option === "-c" ? value : option.slice(2));
    override ??= found;
    if (GIT_VALUE_OPTIONS.has(option)) at++;
  }
  return { at, override: off && RUNS_NO_CHECK.has(args[at] ?? "") ? null : override };
}

function gitBypass(args: string[]): string | null {
  const { at, override } = readGlobals(args);
  if (override) return override;
  const sub = args[at] ?? "";
  const rest = args.slice(at + 1);
  if (sub === "config") {
    const reads = rest.some((a) => /^(--get|--get-all|--get-regexp|-l|--list|get|list)$/.test(a));
    const writes = rest.some((a) =>
      /^(--unset|--unset-all|--add|--replace-all|--rename-section|--remove-section|--edit|-e|set|unset)$/.test(
        a,
      ),
    );
    const singleKeyRead = !writes && rest.filter((a) => !a.startsWith("-")).length === 1;
    return !reads && !singleKeyRead && rest.some(isHooksPathKey)
      ? "git config core.hooksPath"
      : null;
  }
  return VERIFY_SUBCOMMANDS.has(sub) ? noVerifyBypass(sub, rest) : null;
}

export const WRAPPERS = new Set([
  "env",
  "sudo",
  "doas",
  "nice",
  "nohup",
  "timeout",
  "time",
  "command",
  "exec",
  "xargs",
  "chronic",
  "unbuffer",
  "rtk",
]);
const skipsHuskyHooks = (word: string) =>
  /^HUSKY=(0|false)$/i.test(word) || /^HUSKY_SKIP_HOOKS=(1|true)$/i.test(word);

/** `env HUSKY=0 git …`, `sudo -u x git …`: read from the wrapped command on. */
function wrappedBypass(args: string[], depth: number): string | null {
  const husky = args.find(skipsHuskyHooks);
  if (husky) return husky;
  const k = args.findIndex(
    (a) =>
      bin(a) === "git" ||
      SHELLS.has(bin(a)) ||
      FILE_EDITORS.has(bin(a)) ||
      HOOK_WRITERS.has(bin(a)),
  );
  return k < 0 ? null : segmentBypass(args.slice(k).map(quoteWord).join(" "), depth + 1);
}

/** A shell's command string is run: read each multi-word argument as a command. */
function shellStringBypass(args: string[], depth: number): string | null {
  for (const arg of args) {
    const found = /\s/.test(arg) ? commandBypass(arg, depth + 1) : null;
    if (found) return found;
  }
  return wrappedBypass(args, depth); // `cmd /c git commit --no-verify`: the command is its words
}

/** `> .git/hooks/x`, `x>>.git/hooks/x`: an unquoted redirect whose target is a git hook. */
function redirectsOntoHook(raw: string[]): boolean {
  return raw.some((word, i) => {
    const m = /^[^'"]*?>{1,2}\|?(.*)$/s.exec(word);
    if (!m || m[1]!.startsWith("&")) return false;
    return GIT_HOOK_FILES.test(shellWordValue(m[1] || (raw[i + 1] ?? "")));
  });
}

/** The file a writer changes: `tee`'s and `sed -i`'s operands, `dd of=`, `cp`/`install`/`ln`'s destination. */
function writesOntoHook(head: string, args: string[]): boolean {
  const operands = args.filter((a) => !a.startsWith("-"));
  if (head === "tee") return operands.some((a) => GIT_HOOK_FILES.test(a));
  if (head === "dd")
    return args.some((a) => a.startsWith("of=") && GIT_HOOK_FILES.test(a.slice(3)));
  if (head === "sed" || head === "perl") {
    const inPlace = args.some((a) => /^-[A-Za-z]*i|^--in-place/.test(a));
    return inPlace && operands.some((a) => GIT_HOOK_FILES.test(a));
  }
  const t = args.findIndex((a) => a === "-t" || a.startsWith("--target-directory"));
  const target = t < 0 ? operands.at(-1) : (args[t]!.split("=")[1] ?? args[t + 1]);
  return GIT_HOOK_FILES.test(target ?? "");
}

/** A redirect onto a hook, or a command that deletes, edits or overwrites one, named; or null. */
function hookFileBypass(raw: string[], head: string, args: string[]): string | null {
  if (redirectsOntoHook(raw)) return "a redirect onto a git hook";
  if (FILE_EDITORS.has(head))
    return args.some((a) => HOOK_FILES.test(a)) ? `${head} on a git hook` : null;
  return HOOK_WRITERS.has(head) && writesOntoHook(head, args) ? `${head} onto a git hook` : null;
}

function segmentBypass(segment: string, depth: number): string | null {
  const raw = shellWords(segment);
  const words = raw.map(shellWordValue);
  let i = 0;
  // Leading assignments (`HUSKY=0 git commit`) apply to the command they precede.
  for (; i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]!); i++) {
    if (skipsHuskyHooks(words[i]!)) return words[i]!;
  }
  const head = bin(words[i] ?? "");
  const args = words.slice(i + 1);
  const file = hookFileBypass(raw, head, args);
  if (file) return file;
  if (head === "export") return args.find(skipsHuskyHooks) ?? null;
  if (head === "git") return gitBypass(args);
  if (depth >= MAX_DEPTH) return null;
  if (WRAPPERS.has(head)) return wrappedBypass(args, depth);
  return SHELLS.has(head) || head === "eval" ? shellStringBypass(args, depth) : null;
}

/** Re-quote a word so joining and re-splitting keeps it one word. */
export function quoteWord(word: string): string {
  return /^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, "'\\''")}'`;
}

function commandBypass(command: string, depth: number, closed = false): string | null {
  for (const segment of shellSegments(command)) {
    const found = segmentBypass(segment, depth);
    if (found) return found;
  }
  if (closed) return null;
  // `$(…)`, backticks and `cmd /c` run, even inside double quotes.
  for (const inner of nestedBodies(command)) {
    const found = commandBypass(inner, depth + 1, true);
    if (found) return found;
  }
  return null;
}

/** The git-hook bypass in `command`, named, or null. Pure. */
export function gitHookBypass(command: string): string | null {
  if (!command || command.length > 100_000) return null;
  return commandBypass(command, 0);
}

/**
 * The refusal for a hook bypass: what was caught. The agent's own next step (drop the flag and fix
 * what the hook reports) is printed after it by `gate-bash` (`install-gate-next-step`).
 */
export function hookBypassReason(found: string): string {
  return (
    `skips the repository's git hooks (${found}). kit's commit checks run in those hooks, ` +
    "and the agent does not skip them (fail-closed)"
  );
}
