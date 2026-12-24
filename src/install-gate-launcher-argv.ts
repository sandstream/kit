/**
 * A program kit does not know can still launch an argv it is handed: `<tool> mount stdio:// /mnt
 * -- npx -y <pkg>`, `<tool> --command npx -y <pkg>`, `nodemon --exec "npx -y <pkg>"`. The gate read
 * `npx` behind the launchers it knows (`timeout`, `env`, `claude mcp add --`) and not behind one it
 * did not, so the same `npx -y <absent package>` that was refused on its own exited 0 after an
 * unknown launcher (kit-research note on an MCP-as-filesystem tool, Plan item 1). The rule is
 * general rather than a table of launchers: the argv after a launcher's `--`, or after a
 * `--command`/`--cmd`/`--exec` option, is scanned like a command of its own. Only what the scanner
 * already recognises (a package runner or installer) records anything, so `npm test -- --watch`
 * and `git log -- path` stay plain.
 *
 * Programs whose `--` only ends their options before data operands (a pathspec, a pattern, text to
 * print) launch nothing, so their tail is never scanned: `grep -- npx README.md` searches a file.
 */
import { binBase } from "./install-gate-flags.js";

/** Programs whose operands after `--` are data (paths, patterns, text), never an argv to run. */
export const DATA_OPERANDS = new Set([
  "git",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "ag",
  "ack",
  "echo",
  "printf",
  "set",
  "cat",
  "ls",
  "rm",
  "cp",
  "mv",
  "ln",
  "mkdir",
  "rmdir",
  "touch",
  "chmod",
  "chown",
  "head",
  "tail",
  "wc",
  "sort",
  "diff",
  "file",
  "stat",
  "test",
  "[",
  "kill",
  "basename",
  "dirname",
  "realpath",
  "readlink",
]);

/**
 * Launchers one inside the other (`a -- b -- c`) that one command may hold. Each is read with all
 * the words after it, so past this the command is refused as unreadable, never passed.
 */
export const MAX_LAUNCHES = 32;

/** Options whose value, and every word after it, is the argv the program launches. */
const COMMAND_OPTION = /^--(?:command|cmd|exec)(?:=(.*))?$/s;

/** Quote words so the gate's own shell splitter reads them back unchanged. */
function shellQuote(words: readonly string[]): string {
  return words.map((w) => `'${w.replace(/'/g, `'\\''`)}'`).join(" ");
}

/** The words after `--`; a second `--` is no program. */
function afterDashes(args: readonly string[]): string | undefined {
  const at = args.findIndex((w) => w !== "--");
  return at < 0 ? undefined : shellQuote(args.slice(at));
}

/**
 * The argv after `--` or a command option. A lone value with a space (`--exec "npx -y x"`) is a
 * command string the launcher hands to a shell, so it is returned as written.
 */
function launchedTail(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--") return afterDashes(args.slice(i));
    const option = COMMAND_OPTION.exec(args[i]);
    if (!option) continue;
    const words = option[1] === undefined ? args.slice(i + 1) : [option[1], ...args.slice(i + 1)];
    if (words.length === 0) return undefined;
    return words.length === 1 && /\s/.test(words[0]) ? words[0] : shellQuote(words);
  }
  return undefined;
}

/**
 * The command a segment's program hands on to run, or undefined. `tokens` is the segment's argv
 * after shell prefixes (`env`, `sudo`, assignments) were stripped, so `tokens[0]` is the program.
 */
export function launchedCommand(tokens: readonly string[]): string | undefined {
  if (tokens.length < 2 || DATA_OPERANDS.has(binBase(tokens[0]))) return undefined;
  return launchedTail(tokens.slice(1));
}
