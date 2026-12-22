/**
 * The carriers `gate-bash` reads through to reach the command a shell would really run.
 *
 * `sh -c '…'`, `env X=1 …`, `sudo -u x …`, `xargs …`, `npx -y <pkg> …`, `npm exec` / `pnpm dlx`,
 * `$(…)`, backticks, `cmd /c`, PowerShell `-Command` / `-EncodedCommand` and an agent launcher
 * (`herdr pane new --kind claude -- <argv>`) all run another command. A classifier names the commands it cares about (`isTarget`) and reads one of them
 * (`read`); this walk finds them behind any carrier, to a bounded depth.
 *
 * A reader that sets `remote` also reads through container and remote carriers (`docker exec`,
 * `kubectl exec … --`, `ssh host …`; `gate-bash-remote`). Only the nested-agent classifier does.
 *
 * Shared by the nested-agent classifier (`nested-agent-bypass`) and the GitHub token actions
 * (`gh-token-actions`), so both read the same carriers. Read without execution: quoted text is data
 * unless a shell runs it.
 */
import { REMOTE_CARRIERS, remoteCommand } from "./gate-bash-remote.js";
import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import type { Refusal } from "./install-gate-next-step.js";
import { isUnreadOutsideDecision, UNREADABLE_NESTING } from "./install-gate-nested-budget.js";
import { nestedBodies } from "./install-gate-shells.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

/** What a classifier looks for. */
export interface CommandReader<T> {
  /** A command word this classifier reads: `claude`, `/usr/bin/gh`, `@openai/codex@1.0`. */
  isTarget(word: string): boolean;
  /** Read one target command: its word, arguments and the assignments before it. */
  read(head: string, args: string[], env: string[]): T | null;
  /** Also read the command a container or another host runs (`docker exec c <cmd>`, `ssh h <cmd>`). */
  remote?: boolean;
}

const RUNNERS = new Set(["npx", "bunx", "pnpx"]);
const PACKAGE_MANAGERS = new Set(["npm", "pnpm", "yarn", "bun"]);
const RUNNER_SUBCOMMANDS = new Set(["exec", "dlx", "x"]);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
const KEYWORDS = new Set(["if", "then", "else", "elif", "do", "while", "until", "!", "{", "("]);
/** Terminal and agent managers that start a command given after `--` (kit-research copybook-vs-kit). */
const LAUNCHERS = new Set(["herdr"]);

/**
 * The command a launcher starts: `herdr … --kind <agent> -- <argv>` starts `<agent> <argv>`, and
 * `herdr … -- <cmd …>` starts `<cmd …>`. Without `--` it starts nothing (`herdr pane list`).
 */
function launchedCommand(args: readonly string[]): string[] | null {
  const end = args.indexOf("--");
  if (end < 0) return null;
  const at = args.slice(0, end).findIndex((a) => a === "--kind" || a.startsWith("--kind="));
  const kind = at < 0 ? "" : args[at]!.startsWith("--kind=") ? args[at]!.slice(7) : args[at + 1];
  return kind ? [kind, ...args.slice(end + 1)] : args.slice(end + 1);
}

class Walk<T> {
  /** Set when a carrier or an inner command was left unread at `MAX_DEPTH`. */
  exhausted = false;

  constructor(private readonly reader: CommandReader<T>) {}

  private knownHead(word: string): boolean {
    const head = bin(word);
    return (
      this.reader.isTarget(word) ||
      SHELLS.has(head) ||
      WRAPPERS.has(head) ||
      RUNNERS.has(head) ||
      PACKAGE_MANAGERS.has(head) ||
      LAUNCHERS.has(head) ||
      (this.reader.remote === true && REMOTE_CARRIERS.has(head))
    );
  }

  /** `env X=1 gh …`, `npx -y @openai/codex …`, `sudo -u x gh …`: read from the command on. */
  private wrapped(args: string[], depth: number): T | null {
    const k = args.findIndex((a) => this.knownHead(a));
    if (k < 0) return null;
    const env = args.slice(0, k).filter((a) => ASSIGNMENT.test(a));
    return this.words([...env, ...args.slice(k)], depth + 1);
  }

  /** A shell's command string is run: read each multi-word argument as a command. */
  private shellString(args: string[], depth: number): T | null {
    for (const arg of args) {
      const found = /\s/.test(arg) ? this.command(arg, depth + 1) : null;
      if (found) return found;
    }
    return this.wrapped(args, depth);
  }

  /** The command a container or another host runs: words like `sudo`'s, or an ssh string. */
  private remote(head: string, args: string[], depth: number): T | null {
    const inner = remoteCommand(head, args);
    if (!inner) return null;
    return "words" in inner
      ? this.wrapped(inner.words, depth)
      : this.command(inner.text, depth + 1);
  }

  /** A wrapper, runner, package-manager runner or shell around another command. */
  private viaCarrier(head: string, args: string[], depth: number): T | null {
    if (depth >= MAX_DEPTH) {
      if (this.knownHead(head)) this.exhausted = true;
      return null;
    }
    if (this.reader.remote === true && REMOTE_CARRIERS.has(head))
      return this.remote(head, args, depth);
    if (WRAPPERS.has(head) || RUNNERS.has(head)) return this.wrapped(args, depth);
    if (LAUNCHERS.has(head)) {
      const launched = launchedCommand(args);
      return launched ? this.words(launched, depth + 1) : null;
    }
    if (PACKAGE_MANAGERS.has(head) && RUNNER_SUBCOMMANDS.has(args[0] ?? ""))
      return this.wrapped(args.slice(1), depth);
    return SHELLS.has(head) || head === "eval" ? this.shellString(args, depth) : null;
  }

  words(words: readonly string[], depth: number): T | null {
    let i = 0;
    const env: string[] = [];
    for (; i < words.length && (ASSIGNMENT.test(words[i]!) || KEYWORDS.has(words[i]!)); i++)
      if (ASSIGNMENT.test(words[i]!)) env.push(words[i]!);
    const head = words[i] ?? "";
    const args = words.slice(i + 1);
    if (this.reader.isTarget(head)) return this.reader.read(head, args, env);
    return this.viaCarrier(bin(head), args, depth);
  }

  /** `closed`: every body inside `command` is already read beside it. */
  command(command: string, depth: number, closed = false): T | null {
    for (const segment of shellSegments(command)) {
      const found = this.words(segmentWords(segment), depth);
      if (found) return found;
    }
    if (closed) return null;
    for (const inner of nestedBodies(command)) {
      const found = this.command(inner, depth + 1, true);
      if (found) return found;
    }
    return null;
  }
}

/** Grouping characters glued to a word (`(claude`, `-y)`) are syntax, not part of it. */
function segmentWords(segment: string): string[] {
  return shellWords(segment)
    .map((w) => shellWordValue(w).replace(/^[({]+|[)}]+$/g, ""))
    .filter(Boolean);
}

/**
 * The first target `reader` finds in `command`, read through every carrier, or null. `command` is
 * a shell command string, or one argv. Pure.
 */
export function readThroughCarriers<T>(
  command: string | readonly string[],
  reader: CommandReader<T>,
): T | null {
  return walkCarriers(command, reader).found;
}

/**
 * `readThroughCarriers`, and whether the walk stopped at its depth limit with a carrier or an inner
 * command left unread (`exhausted`). A caller that must fail closed, such as the child-agent count
 * in `session-limits`, treats an exhausted walk as unread. Text past the nesting budget is unread
 * too; inside a `gate-bash` decision it throws on, and the decision refuses. Pure.
 */
export function walkCarriers<T>(
  command: string | readonly string[],
  reader: CommandReader<T>,
): { found: T | null; exhausted: boolean } {
  const walk = new Walk(reader);
  let found: T | null = null;
  try {
    if (typeof command !== "string") found = walk.words(command, 0);
    else if (command && command.length <= 100_000) found = walk.command(command, 0);
  } catch (err) {
    if (!isUnreadOutsideDecision(err)) throw err;
    walk.exhausted = true;
  }
  return { found, exhausted: walk.exhausted };
}

const NOTHING: CommandReader<never> = { isTarget: () => false, read: () => null };

/**
 * The refusal for a command that nests carriers deeper than any reader follows, or null. The
 * readers stop at `MAX_DEPTH` and find nothing below it, so this has to answer before they do.
 */
export function nestingRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  const texts = [heredocs.command, ...heredocs.expansions];
  return texts.some((text) => walkCarriers(text, NOTHING).exhausted) ? UNREADABLE_NESTING : null;
}
