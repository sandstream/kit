/**
 * A path a command names once and uses after: `S=/tmp/work; cp a.txt $S/b.txt`.
 *
 * Each of the gate's readers refuses a path it cannot resolve, and `$S` is one, although its value
 * stands at the start of the same command. Replaying a month of one agent's commands (27,616), about
 * 480 were refused for this alone (kit-research issue 353, 2026-12-25). `install-gate-shell-vars`
 * reads a command once more with its values written in, but the command as typed was still read too.
 * Here the value takes the place of the variable before anything is read, so it must be certain that
 * the shell does the same. All of this has to hold, or the variable stays as it is:
 *
 *   - it is set in the assignments the command starts with (`S=/tmp/x`, `export S=/tmp/x`), which
 *     always run and always succeed; only `set -e` or a `cd` that cannot keep them from running may
 *     stand before them (`cd /work; S=/tmp/x`, `cd /work && S=/tmp/x` when `/work` exists);
 *   - its value is one plain word: no space, quote, glob or substitution;
 *   - its name stands nowhere else in the text except as `$S` or `${S}`: not set again, read, unset
 *     or named to `printf -v`;
 *   - nothing in the command can set it unseen: `eval`, `source` or `.`;
 *   - the gate's own environment does not hold it.
 *
 * Only what this shell expands is replaced. In single quotes and in a here-document `$S` stays, since
 * another shell reads it there and may not know it. Read without execution. Pure but for `env`
 * and the look at that folder.
 */
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { commentEnd, DELIMITERS, quoteAfter } from "./install-gate-shell-chars.js";

/** One assignment at the start of the text, with what separates it from the next command. */
const LEADING =
  /^\s*(?:export\s+)?([A-Za-z_]\w*)=("[^"\n]*"|'[^'\n]*'|[^\s;&|<>()"'`\\]*)[ \t]*(?:;(?!;)|&&|\n)/;
/**
 * What may stand before the assignments: `cd` to a plain path and `set -e`. After `&&` the
 * assignment runs only when the `cd` works, so there the folder has to exist.
 */
const BEFORE =
  /^\s*(?:cd[ \t]+([\w./@%+=:,~-]+)|set[ \t]+-[a-z]+(?:[ \t]+pipefail)?)[ \t]*(;(?!;)|&&|\n)/;
const PLAIN = /^[\w./@%+=:,-]+$/;
const STARTS = /^\s*(?:export\s+)?(?:\w+=|cd\s|set\s)/;
/** What can set a variable without naming it, here or in what the command reads. */
const UNSEEN =
  /\beval\b|(?:^|[;&|({`\n]|\b(?:then|do|else|if|time|command|builtin)\s|!\s)\s*(?:source|\.)(?=\s)/;
const REFERENCE = /\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})/y;
const HEREDOC = /(?<!<)<<(-?)(?!<)[ \t]*(?:(["'])([\w.-]+)\2|\\?([\w.-]+))/g;
const OPENER = /(?<!<)<<(?!<)/g;
const MAX_TEXT = 100_000;
/** A longer value is no path, and `B=$A$A; C=$B$B; …` doubles it each time. */
const MAX_VALUE = 1000;
/** Assignments read at the start; each one is looked up in the whole text. */
const MAX_SET = 32;

/** `raw` as the shell stores it, or null when kit cannot say. */
function plainValue(raw: string, known: ReadonlyMap<string, string>): string | null {
  if (raw.startsWith("'")) return PLAIN.test(raw.slice(1, -1)) ? raw.slice(1, -1) : null;
  const quoted = raw.startsWith('"');
  const body = quoted ? raw.slice(1, -1) : raw.replace(/^~(?=\/|$)/, homedir());
  const value = body.replace(
    /\$(?:(\w+)|\{(\w+)\})/g,
    (m, a?: string, b?: string) => known.get((a ?? b)!) ?? m,
  );
  return value.length <= MAX_VALUE && PLAIN.test(value) ? value : null;
}

/**
 * The names in `text` that stand there once and are otherwise only used: every other mention is
 * `$NAME` or `${NAME}`.
 */
function setOnce(text: string): Set<string> {
  const others = new Map<string, number>();
  for (const m of text.matchAll(/(?<!\w)[A-Za-z_]\w*/g)) {
    const [name, before] = [m[0], text.slice(Math.max(0, m.index - 2), m.index)];
    const used = before.endsWith("$") || (before === "${" && text[m.index + name.length] === "}");
    if (!used) others.set(name, (others.get(name) ?? 0) + 1);
  }
  return new Set([...others].filter(([, count]) => count === 1).map(([name]) => name));
}

/** Whether the assignment after `m`, a match of `BEFORE`, runs for certain. */
const surelyFollows = ([, folder, joined]: RegExpExecArray): boolean =>
  joined !== "&&" || folder === undefined || (isAbsolute(folder) && existsSync(join(folder, ".")));

/** Where the assignments of `text` begin: after each `BEFORE` that lets them run for certain. */
function assignmentsAt(text: string): number {
  let at = 0;
  for (let n = 0; n < MAX_SET; n++) {
    const m = BEFORE.exec(text.slice(at));
    if (!m || !surelyFollows(m)) break;
    at += m[0].length;
  }
  return at;
}

/** The variables `text` starts by setting, and where the commands after them begin. */
function constants(
  text: string,
  env: NodeJS.ProcessEnv,
): { known: Map<string, string>; at: number } {
  const known = new Map<string, string>();
  const once = setOnce(text);
  let at = assignmentsAt(text);
  for (let n = 0; n < MAX_SET; n++) {
    const m = LEADING.exec(at === 0 ? text : text.slice(at));
    if (!m) break;
    const [all, name, raw] = m as unknown as [string, string, string];
    const value = env[name] === undefined && once.has(name) ? plainValue(raw, known) : null;
    if (value !== null) known.set(name, value);
    at += all.length;
  }
  return { known, at };
}

/** Does a comment start at `i`, or a substitution inside double quotes, whose quotes are its own? */
const startsComment = (text: string, i: number, quote: string) =>
  !quote && text[i] === "#" && DELIMITERS.has(text[i - 1] ?? " ");
const startsNested = (text: string, i: number, quote: string) =>
  quote === '"' && (text[i] === "`" || text.startsWith("$(", i));

/** The last index of the comment or the escaped character that starts at `i`, or -1. */
function skippedEnd(text: string, i: number, quote: string): number {
  if (startsComment(text, i, quote)) return commentEnd(text, i);
  return text[i] === "\\" && quote !== "'" ? i + 1 : -1;
}

/** The known reference that starts at `i`: its length and its value. */
function knownAt(text: string, i: number, quote: string, known: ReadonlyMap<string, string>) {
  if (text[i] !== "$" || quote === "'") return null;
  REFERENCE.lastIndex = i;
  const m = REFERENCE.exec(text);
  const value = m ? known.get((m[1] ?? m[2])!) : undefined;
  return m && value !== undefined ? { length: m[0].length, value } : null;
}

/** The index of the `)` closing the `$(` at `from`, or -1 when unbalanced. */
function substitutionEnd(text: string, from: number): number {
  let depth = 0;
  let quote = "";
  for (let i = from + 2; i < text.length; i++) {
    const c = text[i]!;
    if (c === "\\" && quote !== "'") {
      i++;
      continue;
    }
    if (quote) {
      quote = quoteAfter(quote, text, i);
      continue;
    }
    if (c === "(") depth++;
    else if (c === ")") {
      if (depth === 0) return i;
      depth--;
    } else quote = quoteAfter("", text, i);
  }
  return -1;
}

const nestedEnd = (text: string, i: number): number =>
  text.startsWith("$(", i) ? substitutionEnd(text, i) : -1;

function writeStep(
  text: string,
  i: number,
  quote: string,
  known: ReadonlyMap<string, string>,
): { chunk: string; quote: string; end: number } {
  const skipped = skippedEnd(text, i, quote);
  const found = skipped < 0 ? knownAt(text, i, quote, known) : null;
  const end = found ? i + found.length - 1 : Math.max(i, skipped);
  const nextQuote = !found && skipped < 0 ? quoteAfter(quote, text, i) : quote;
  return { chunk: found ? found.value : text.slice(i, end + 1), quote: nextQuote, end };
}

/**
 * `text` with the known variables written in. `closed` is false when it ends inside a quote, or
 * where kit stopped: the rest of the text is then as typed.
 */
function writeIn(
  text: string,
  known: ReadonlyMap<string, string>,
): { out: string; closed: boolean } {
  let out = "";
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    if (startsNested(text, i, quote)) {
      const end = nestedEnd(text, i);
      if (end < 0) return { out: out + text.slice(i), closed: false };
      out += text.slice(i, end + 1);
      i = end;
      continue;
    }
    const next = writeStep(text, i, quote, known);
    out += next.chunk;
    quote = next.quote;
    i = next.end;
  }
  return { out, closed: quote === "" };
}

/** What ends a here-document: its name on a line, after tabs for `<<-`; null for one kit cannot read. */
type Ending = { name: string; tabs: boolean } | null;

function ends(line: string, ending: Ending): boolean {
  const text = line.replace(/\n$/, "");
  return ending !== null && (ending.tabs ? text.replace(/^\t+/, "") : text) === ending.name;
}

/** The endings of the here-documents `line` opens. */
function endings(line: string): Ending[] {
  const found: Ending[] = [...line.matchAll(HEREDOC)].map(([, dash, , quoted, bare]) => ({
    name: (quoted ?? bare)!,
    tabs: dash === "-",
  }));
  return found.length === (line.match(OPENER)?.length ?? 0) ? found : [...found, null];
}

/** The lines of `text` in turns: commands, the bodies of here-documents, commands, … */
function parts(text: string): string[] {
  const out = [""];
  let waiting: Ending[] = [];
  for (const line of text.split(/(?<=\n)/)) {
    out[out.length - 1] += line;
    const inBody = waiting.length > 0;
    if (!inBody) waiting = endings(line);
    else if (ends(line, waiting[0]!)) waiting.shift();
    if (inBody !== waiting.length > 0) out.push("");
  }
  return out;
}

/** `command` with each path it sets once, at its start, written in where the shell expands it. */
export function withConstants(command: string, env: NodeJS.ProcessEnv = process.env): string {
  if (command.length > MAX_TEXT || !STARTS.test(command)) return command;
  if (!command.includes("$") || UNSEEN.test(command)) return command;
  const { known, at } = constants(command, env);
  if (known.size === 0) return command;
  const pieces = parts(command.slice(at));
  let out = "";
  for (const [i, piece] of pieces.entries()) {
    const written = i % 2 === 0 ? writeIn(piece, known) : { out: piece, closed: true };
    out += written.out;
    // A quote left open: what looked like a here-document is text, so the rest stays as typed.
    if (!written.closed) return command.slice(0, at) + out + pieces.slice(i + 1).join("");
  }
  return command.slice(0, at) + out;
}
