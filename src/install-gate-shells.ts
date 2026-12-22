/**
 * Command text that a Windows shell runs, so the install gate can scan it like a top-level command.
 *
 * The gate already recurses into `sh -c '…'` and `bash -lc "…"`. `cmd /c npm install x`,
 * `powershell -c "npm install x"` and `pwsh -Command "pip install x"` passed silently: kit-research
 * `clickfix-vs-kit-install-gate` measured all three as BREAK. kit ships to native Windows, where
 * these are the ordinary shells.
 *
 * Read without execution or expansion, each to the end of its line. When the boundary between a
 * flag's value and the command is unknown, every candidate is returned: an extra scan can only
 * block more. A line that repeats these shells returns the rest of the line once for each, so the
 * text returned counts against `NestedBudget`; past it the gate refuses.
 */
import { NestedBudget } from "./install-gate-nested-budget.js";
import { substitutionBodies } from "./install-gate-substitutions.js";

// The binary, optionally path-qualified (`C:\Windows\System32\cmd.exe`), at a command head.
// Windows names are case-insensitive.
const WINDOWS_SHELL_HEAD =
  /(?:^|[\s;&|(])(?:[^\s;&|(]*[\\/])?(cmd|powershell|pwsh)(?:\.exe)?(?=\s|$)/gi;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/** What the Windows shells in one text run. */
export class WindowsBodies {
  /**
   * The rest of a line, as written. Whatever it holds stands in the text it came from too, so the
   * carriers in it are found there and are not looked for again. For a line of prose that names
   * PowerShell many times, looking again would multiply the work at every mention.
   */
  readonly plain = new Set<string>();
  /**
   * Text its surroundings did not show as written: a quoted body without its quotes, a decoded
   * `-EncodedCommand`, an `.InvokeScript(…)` argument. It can hold carriers of its own.
   */
  readonly opened = new Set<string>();

  /** A command body as written, unquoted, and through any literal `.InvokeScript(...)` in it. */
  read(body: string, asWritten: boolean): void {
    const trimmed = body.trim();
    if (!trimmed) return;
    (asWritten ? this.plain : this.opened).add(trimmed);
    this.open(unquote(trimmed), trimmed);
  }

  get size(): number {
    return this.plain.size + this.opened.size;
  }

  open(text: string, outer = ""): void {
    if (text !== outer && text.trim()) this.opened.add(text);
    for (const inner of invokeScriptBodies(text)) this.opened.add(inner);
  }
}

function unquote(text: string): string {
  const t = text.trim();
  const q = t[0];
  if ((q === '"' || q === "'") && t.length > 1 && t.endsWith(q)) return t.slice(1, -1);
  return t;
}

/** Everything after the first `/c` or `/k` among cmd's leading switches, glued (`/q/c`) or not. `/s` quote rules: strip one pair. */
function cmdBodies(rest: string, out: WindowsBodies): boolean {
  const match = rest.match(/^((?:\s*\/(?![ck])[a-z](?::[^\s/]*)?)*)\s*\/[ck](.*)$/is);
  if (!match) return false;
  out.read(match[2]!, /^\s/.test(match[2]!)); // `/cpowershell …` hides its first word
  return true;
}

/** A PowerShell parameter token, `-Name[:value]` or `/Name[:value]`, lower-cased without its prefix. */
function param(token: string): { name: string; inline?: string } | null {
  const m = token.match(/^[-/]([A-Za-z][A-Za-z0-9]*)(?::(.*))?$/);
  if (!m) return null;
  return m[2] !== undefined
    ? { name: m[1]!.toLowerCase(), inline: m[2] }
    : { name: m[1]!.toLowerCase() };
}

/** PowerShell accepts any prefix of a parameter name. `-c` is `-Command`, `-e` / `-ec` encoded. */
const isCommand = (name: string) => "command".startsWith(name);
const isEncoded = (name: string) => name === "ec" || "encodedcommand".startsWith(name);

/** Extract literal string arguments passed to `.InvokeScript(...)` (e.g. `${ExecutionContext}.InvokeCommand.InvokeScript('...')`). */
function invokeScriptBodies(body: string): string[] {
  const out: string[] = [];
  for (const m of body.matchAll(/\.InvokeScript\(\s*(?:'([^']+)'|"([^"]+)")\s*\)/gi)) {
    const inner = (m[1] ?? m[2] ?? "").trim();
    if (inner) out.push(inner);
  }
  return out;
}

function decodeEncoded(token: string | undefined, out: WindowsBodies): void {
  const b64 = unquote(token ?? "");
  if (!b64 || !BASE64.test(b64)) return;
  // -EncodedCommand is base64 of UTF-16LE text.
  out.open(Buffer.from(b64, "base64").toString("utf16le").replace(/\0/g, ""));
}

/** Whether `tokens[i]` follows a parameter with no inline value, and so may be that value. */
function isParamValue(tokens: string[], i: number): boolean {
  const prev = i > 0 ? param(tokens[i - 1]!) : null;
  return prev !== null && prev.inline === undefined;
}

/** `-Command` text: its inline `:value`, if any, joined to the tokens after it. */
function commandText(inline: string | undefined, restTail: string): string {
  if (inline === undefined) return restTail;
  return restTail ? `${inline} ${restTail}` : inline;
}

/**
 * The script text `powershell` / `pwsh` runs. `-Command` and `-EncodedCommand` (any prefix, `-` or
 * `/`, space-separated or `:value` inline) for both. A bare first argument is a command for Windows
 * PowerShell only (pwsh's default is `-File`), and since a flag's value is not known to be one, both
 * readings are returned.
 */
function powershellBodies(
  rest: string,
  windowsPowerShell: boolean,
  budget: NestedBudget,
  out: WindowsBodies,
): void {
  const tokens = rest.trim().split(/\s+/).filter(Boolean);
  budget.spend(rest.length);
  let tails = 0;
  const tail = (from: number) => {
    if (tails++ > 0) budget.spend(rest.length);
    return tokens.slice(from).join(" ");
  };
  for (let i = 0; i < tokens.length; i++) {
    const p = param(tokens[i]!);
    if (p === null) {
      // After a parameter without an inline value this may be its value (`-w hidden`): already read both ways, go on.
      if (isParamValue(tokens, i)) continue;
      if (windowsPowerShell) out.read(tail(i), true);
      break;
    }
    if (p.name === "file" || p.name === "f") break; // a script file: not command text
    if (isCommand(p.name)) {
      out.read(commandText(p.inline, tail(i + 1)), p.inline === undefined);
      break;
    }
    if (isEncoded(p.name)) {
      decodeEncoded(p.inline !== undefined ? p.inline : tokens[i + 1], out);
      break;
    }
    // Any other parameter without an inline value may take a value. If it does not, the next token is the command.
    if (p.inline === undefined) {
      const next = tokens[i + 1];
      if (windowsPowerShell && next !== undefined && param(next) === null)
        out.read(tail(i + 1), true);
    }
  }
}

/** Where the quote still open at the end of the line from `start` opens, or -1. */
function openQuote(text: string, start: number, lineEnd: number): number {
  let open = -1;
  for (let i = start; i < lineEnd; i++) {
    const c = text[i];
    if (c === "\\" && text[open] !== "'") i++;
    else if (open >= 0) open = c === text[open] ? -1 : open;
    else if (c === "'" || c === '"') open = i;
  }
  return open;
}

/** The whole string whose quote opens at `open`, with its later lines, or "" when it never closes. */
function quotedLines(text: string, open: number, budget: NestedBudget): string {
  const quote = text[open]!;
  let end = open + 1;
  while (end < text.length && text[end] !== quote)
    end += text[end] === "\\" && quote === '"' ? 2 : 1;
  budget.spend(end - open);
  const body = end < text.length ? text.slice(open + 1, end) : "";
  return quote === '"' ? body.replace(/\\(["\\$`])/g, "$1") : body;
}

/** Command text run by `cmd /c|/k` or `powershell`/`pwsh` anywhere in `command`. Pure. */
export function windowsShellBodies(command: string): WindowsBodies {
  const out = new WindowsBodies();
  const budget = new NestedBudget();
  let lineEnd = -1;
  for (const m of command.matchAll(WINDOWS_SHELL_HEAD)) {
    const start = m.index + m[0].length;
    if (lineEnd < start) lineEnd = command.indexOf("\n", start);
    if (lineEnd < 0) lineEnd = command.length;
    const rest = command.slice(start, lineEnd);
    const shell = m[1]!.toLowerCase();
    const before = out.size;
    if (shell !== "cmd") powershellBodies(rest, shell === "powershell", budget, out);
    else if (cmdBodies(rest, out)) budget.spend(rest.length);
    if (out.size === before || lineEnd === command.length) continue;
    // `powershell -c "…` can go on past the line; its lines are commands of their own.
    const open = openQuote(command, start, lineEnd);
    if (open >= 0) out.open(quotedLines(command, open, budget));
  }
  return out;
}

/**
 * Every command text inside `text` that a Windows shell runs or `expand` finds, and every one
 * inside those, each once and as `normalize` gives it.
 * Past the budget it throws `UnreadableNesting`: nested text is read in full or refused.
 */
export function expandNested(
  text: string,
  expand: (text: string) => Iterable<string>,
  normalize: (text: string) => string = (t) => t,
): Set<string> {
  const found = new Set<string>();
  const queue = [text];
  const budget = new NestedBudget();
  const add = (raw: string, again: boolean) => {
    const body = normalize(raw);
    if (found.has(body)) return;
    budget.spend(body.length);
    found.add(body);
    if (again) queue.push(body);
  };
  // A cursor, not `queue.shift()`, which is O(N) for each text taken.
  for (let at = 0; at < queue.length; at++) {
    const next = queue[at]!;
    const windows = windowsShellBodies(next);
    for (const body of windows.opened) add(body, true);
    for (const body of expand(next)) add(body, true);
    for (const body of windows.plain) add(body, false);
  }
  return found;
}

/**
 * Every command text inside `text` that `$(…)`, backticks, `cmd` or PowerShell runs. The list is
 * complete, so a reader does not take the bodies of a body again.
 */
export function nestedBodies(text: string): Set<string> {
  return expandNested(text, substitutionBodies);
}
