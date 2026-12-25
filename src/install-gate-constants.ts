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
 *     always run and always succeed;
 *   - its value is one plain word: no space, quote, glob or substitution;
 *   - its name stands nowhere else in the text except as `$S` or `${S}`: not set again, read, unset
 *     or named to `printf -v`;
 *   - nothing in the command can set it unseen: `eval`, `source` or `.`;
 *   - the gate's own environment does not hold it.
 *
 * Only what this shell expands is replaced. In single quotes and in a here-document `$S` stays, since
 * another shell reads it there and may not know it. Read without execution. Pure but for `env`.
 */
import { homedir } from "node:os";
import { commentEnd, DELIMITERS, quoteAfter } from "./install-gate-shell-chars.js";

/** One assignment at the start of the text, with what separates it from the next command. */
const LEADING =
  /^\s*(?:export\s+)?([A-Za-z_]\w*)=("[^"\n]*"|'[^'\n]*'|[^\s;&|<>()"'`\\]*)[ \t]*(?:;(?!;)|&&|\n)/;
const PLAIN = /^[\w./@%+=:,-]+$/;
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

/** Is every mention of `name` in `text`, but for its one assignment, a plain use of its value? */
function setOnce(text: string, name: string): boolean {
  const all = text.match(new RegExp(`(?<!\\w)${name}(?!\\w)`, "g"))?.length ?? 0;
  const uses = text.match(new RegExp(`\\$(?:${name}(?!\\w)|\\{${name}\\})`, "g"))?.length ?? 0;
  return all === uses + 1;
}

/** The variables `text` starts by setting, and where the commands after them begin. */
function constants(
  text: string,
  env: NodeJS.ProcessEnv,
): { known: Map<string, string>; at: number } {
  const known = new Map<string, string>();
  let at = 0;
  for (let n = 0; n < MAX_SET; n++) {
    const m = LEADING.exec(at === 0 ? text : text.slice(at));
    if (!m) break;
    const [all, name, raw] = m as unknown as [string, string, string];
    const value = env[name] === undefined && setOnce(text, name) ? plainValue(raw, known) : null;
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
    if (startsNested(text, i, quote)) return { out: out + text.slice(i), closed: false };
    const skipped = skippedEnd(text, i, quote);
    const found = skipped < 0 ? knownAt(text, i, quote, known) : null;
    const end = found ? i + found.length - 1 : Math.max(i, skipped);
    if (!found && skipped < 0) quote = quoteAfter(quote, text, i);
    out += found ? found.value : text.slice(i, end + 1);
    i = end;
  }
  return { out, closed: quote === "" };
}

/** The line that ends each here-document `line` opens; one kit cannot read never ends. */
function endings(line: string): RegExp[] {
  const found = [...line.matchAll(HEREDOC)].map(([, dash, , quoted, bare]) => {
    const name = (quoted ?? bare)!.replace(/\./g, "\\.");
    return new RegExp(`^${dash ? "\\t*" : ""}${name}\\n?$`);
  });
  const opened = line.match(OPENER)?.length ?? 0;
  return found.length === opened ? found : [...found, /^(?!)/];
}

/** The lines of `text` in turns: commands, the bodies of here-documents, commands, … */
function parts(text: string): string[] {
  const out = [""];
  let waiting: RegExp[] = [];
  for (const line of text.split(/(?<=\n)/)) {
    out[out.length - 1] += line;
    const inBody = waiting.length > 0;
    if (!inBody) waiting = endings(line);
    else if (waiting[0]!.test(line)) waiting.shift();
    if (inBody !== waiting.length > 0) out.push("");
  }
  return out;
}

/** `command` with each path it sets once, at its start, written in where the shell expands it. */
export function withConstants(command: string, env: NodeJS.ProcessEnv = process.env): string {
  if (command.length > MAX_TEXT || !/^\s*(?:export\s+)?\w+=/.test(command)) return command;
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
