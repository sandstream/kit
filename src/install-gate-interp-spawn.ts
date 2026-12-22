/**
 * A command literal that inline interpreter code hands to a process call.
 *
 * `git push --force origin main` was refused and
 * `python3 -c "import os; os.system('git push --force origin main')"` passed, as did the same call
 * through `subprocess.run([...])`, `node -e "…execSync('gh auth token')"`, `perl -e "system(…)"`,
 * `ruby -e`, and a program fed to `python3 -` or `node` by a here-document or a here-string
 * (kit-research `owasp-personal-agents-adversa-deny-wrap-vs-kit`, decision D1). The interpreter
 * hands that literal to a shell or to `exec` exactly as `bash <<< '<cmd>'` does, so the literal is
 * handed to every check as a command text, beside the command itself (`splitHeredocs`).
 *
 * Read: Python `os.system`, `os.popen`, `os.exec*` / `os.spawn*`, `subprocess.*`; Node
 * `child_process` `exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`; Perl and
 * Ruby `system`, `exec`, `spawn`, backticks, `qx` and `%x`; PHP `system`, `exec`, `shell_exec`,
 * `passthru`, `popen` and backticks. A string argument is read as the command; a list, or a command
 * followed by more strings or an array, is joined with spaces.
 *
 * Only literals. An argument that is a variable, an f-string, a template or an interpolating
 * string with a substitution, a concatenation or a call is not read here; the call that takes it is
 * refused by `install-gate-interp-computed` (the owner, 2026-12-21: a command kit cannot read is
 * refused). Declared limits: a literal in an interpreter reached through a nested shell
 * (`bash -c "python3 -c …"`); a program read from a file (`python3 run.py`) or piped from another
 * command.
 *
 * Read without execution. Pure.
 */
import { bin } from "./install-gate-hooks.js";
import { nodeNames, pythonNames } from "./install-gate-interp-names.js";
import { backtickSpans } from "./install-gate-substitutions.js";
import { INLINE } from "./install-gate-token-reads.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import {
  shellPipelines,
  shellWords,
  shellWordValue,
  stripRedirections,
  substitutionBodies,
} from "./install-gate-words.js";

export type Lang = "python" | "node" | "perl" | "ruby" | "php";

const LANG: Record<string, Lang> = {
  node: "node",
  nodejs: "node",
  bun: "node",
  deno: "node",
  python: "python",
  python2: "python",
  python3: "python",
  perl: "perl",
  ruby: "ruby",
  php: "php",
};

/** The calls that start a process, per language; the match ends where the arguments begin. */
export const CALLS: Record<Lang, RegExp> = {
  python:
    /(?<![\w.])(?:os\.(system|popen|exec[lv]p?e?|spawn[lv]p?e?)|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|(system|popen))\s*\(/g,
  node: /(?<![\w$])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(/g,
  perl: /(?<![\w$>:])(?:CORE::(?:GLOBAL::)?)?(?:system|exec)\b\s*(\(?)/g,
  ruby: /(?<![\w$.:])(?:(?:Kernel|Process|self)\s*(?:\.|::)\s*)?(?:system|exec|spawn|IO\.popen|Open3\.(?:capture2e?|capture3|popen2e?|popen3))\b\s*(\(?)/g,
  php: /(?<![\w$>:])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(/g,
};

/** What a string with a substitution looks like in each language: such a string is not a literal. */
export const INTERPOLATES: Record<Lang, RegExp | null> = {
  python: null,
  node: /\$\{/,
  perl: /[$@]/,
  ruby: /#\{/,
  php: /\$/,
};

export type Item = { str: string } | { list: string[] } | null;

const OPEN: Record<string, string> = { "(": ")", "[": "]", "{": "}" };

/** One argument of a process call: what it says, and its own text. */
export interface Argument {
  item: Item;
  text: string;
}

/** The end of a quoted string that starts at `p` (its opening quote), or -1. */
function stringEnd(code: string, p: number): number {
  const triple = code.startsWith(code[p]!.repeat(3), p) ? code[p]!.repeat(3) : "";
  const close = triple || code[p]!;
  for (let i = p + close.length; i < code.length; i++) {
    if (code[i] === "\\") i++;
    else if (code.startsWith(close, i)) return i + close.length;
  }
  return -1;
}

/** The interpreter's own path, by the name each language gives it: as good as a literal. */
const SELF: Partial<Record<Lang, [string, string]>> = {
  python: ["sys.executable", "python3"],
  node: ["process.execPath", "node"],
  perl: ["$^X", "perl"],
};

function selfAt(code: string, p: number, lang: Lang): { value: string; end: number } | null {
  const self = SELF[lang];
  return self && code.startsWith(self[0], p) ? { value: self[1], end: p + self[0].length } : null;
}

/** The value of the string literal at `p` (prefix included), or null when it is not a literal. */
function stringAt(code: string, p: number, lang: Lang): { value: string; end: number } | null {
  const prefix = /^[rRbBuU]{0,2}/.exec(code.slice(p, p + 2))![0];
  if (lang !== "python" && prefix) return null;
  const q = p + prefix.length;
  const quote = code[q];
  if (quote !== "'" && quote !== '"' && !(quote === "`" && lang === "node")) return null;
  const end = stringEnd(code, q);
  if (end < 0) return null;
  const width = code.startsWith(quote.repeat(3), q) && lang === "python" ? 3 : 1;
  const body = code.slice(q + width, end - width);
  const interpolates = INTERPOLATES[lang];
  if ((quote !== "'" || lang === "node") && interpolates?.test(body)) return null;
  return { value: unescape(body, lang, quote, /r/i.test(prefix)), end };
}

function unescape(body: string, lang: Lang, quote: string, raw: boolean): string {
  if (raw) return body;
  if (quote === "'" && lang !== "python" && lang !== "node")
    return body.replace(/\\([\\'])/g, "$1");
  return body.replace(/\\(.)/gs, (_m, c: string) =>
    c === "n" ? "\n" : c === "t" ? "\t" : c === "r" ? "\r" : c,
  );
}

/** Skip one argument that is not a literal: up to the next top-level `,` or the close. */
function skipArgument(code: string, p: number, close: string): number {
  const stack: string[] = [];
  for (let i = p; i < code.length; i++) {
    const c = code[i]!;
    if (c === "'" || c === '"' || c === "`") {
      const end = stringEnd(code, i);
      if (end < 0) return code.length;
      i = end - 1;
    } else if (OPEN[c]) stack.push(OPEN[c]);
    else if (stack.length > 0 && c === stack[stack.length - 1]) stack.pop();
    else if (stack.length === 0 && (c === "," || close.includes(c))) return i;
  }
  return code.length;
}

const skipSpace = (code: string, p: number) => p + /^\s*/.exec(code.slice(p))![0].length;

/** A list literal of strings at `p` (`[` already seen), or null. */
function listAt(code: string, p: number, lang: Lang): { list: string[]; end: number } | null {
  const list: string[] = [];
  let i = skipSpace(code, p + 1);
  while (code[i] !== "]") {
    const s = selfAt(code, i, lang) ?? stringAt(code, i, lang);
    if (!s) return null;
    list.push(s.value);
    i = skipSpace(code, s.end);
    if (code[i] === ",") i = skipSpace(code, i + 1);
    else if (code[i] !== "]") return null;
  }
  return { list, end: i + 1 };
}

/** Words that end the arguments of a call written without parentheses (`system "ls" or die`). */
const MODIFIER = /^(?:(?:or|and|if|unless|while|until|do)\b|\|\||&&|==|!=|\)|\?)/;

/** Does the argument list end, or its next argument start, at `p`? */
function argumentEnds(code: string, p: number, close: string): boolean {
  if (p >= code.length || code[p] === "," || close.includes(code[p]!)) return true;
  return close !== ")" && MODIFIER.test(code.slice(p, p + 8));
}

/** One argument at `p`: a string literal, a list of string literals, or null; and where it ends. */
function itemAt(code: string, p: number, lang: Lang, close: string): { item: Item; end: number } {
  const lit =
    code[p] === "[" ? listAt(code, p, lang) : (selfAt(code, p, lang) ?? stringAt(code, p, lang));
  if (lit) {
    const end = code.startsWith(".split()", lit.end) ? lit.end + ".split()".length : lit.end;
    // Without parentheses a newline ends the call, so only blanks are skipped before it.
    const next = end + (close === ")" ? /^\s*/ : /^[ \t]*/).exec(code.slice(end))![0].length;
    if (argumentEnds(code, next, close)) {
      return { item: "list" in lit ? { list: lit.list } : { str: lit.value }, end: next };
    }
  }
  return { item: null, end: skipArgument(code, p, close) };
}

/**
 * Process calls, or words that look like one, read per program. A program with more counts as unread
 * (`install-gate-interp-computed`): each call costs time, and the hook has a time limit.
 */
export const MAX_CALLS = 256;

/** Arguments read per call. A call with this many counts as unread (`install-gate-interp-computed`). */
export const MAX_ARGUMENTS = 32;

/** The arguments of a call starting at `p`, up to its close (bounded). */
export function argumentsAt(code: string, p: number, lang: Lang, close: string): Argument[] {
  const items: Argument[] = [];
  let i = skipSpace(code, p);
  while (i < code.length && items.length < MAX_ARGUMENTS && !close.includes(code[i]!)) {
    const { item, end } = itemAt(code, i, lang, close);
    items.push({ item, text: code.slice(i, end).trim() });
    i = code[end] === "," ? skipSpace(code, end + 1) : end;
    if (code[end] !== ",") break;
  }
  return items;
}

/** The command the leading literal arguments name, or null when the first is not a literal. */
function commandOf(items: Item[], execForm: boolean): string | null {
  let args = items;
  if (execForm) {
    // os.spawnlp(os.P_WAIT, path, arg0, …) and os.execvp(path, [arg0, …]): argv follows the path.
    while (args.length > 0 && args[0] === null) args = args.slice(1);
    if (!args[0] || !("str" in args[0])) return null;
    args = args.slice(1);
  }
  const words: string[] = [];
  for (const item of args) {
    if (item === null) break;
    if ("list" in item) {
      words.push(...item.list);
      break;
    }
    words.push(item.str);
  }
  return words.length > 0 && args[0] !== null ? words.join(" ") : null;
}

/** Backticks, `qx(…)` and `%x(…)`: a command in Perl, Ruby and PHP, read or not. */
export function quotedCommands(code: string, lang: Lang): { text: string; index: number }[] {
  if (lang !== "perl" && lang !== "ruby" && lang !== "php") return [];
  const out: { text: string; index: number }[] = [];
  for (const span of backtickSpans(code)) {
    if (out.push(span) > MAX_CALLS) return out;
  }
  for (const m of code.matchAll(/(?<![\w$])(?:qx|%x)\s*([({[])/g)) {
    const from = m.index + m[0].length;
    const end = code.indexOf(OPEN[m[1]!]!, from);
    if (end > 0) out.push({ text: code.slice(from, end), index: m.index });
    if (end < 0 || out.length > MAX_CALLS) break;
  }
  return out;
}

/** Each command literal `code`, written in `lang`, hands to a process call. */
export function spawnLiterals(code: string, lang: Lang): string[] {
  if (!code || code.length > 100_000) return [];
  const out = quotedCommands(code, lang)
    .map((c) => c.text)
    .filter((c) => !INTERPOLATES[lang]!.test(c));
  let count = 0;
  for (const m of code.matchAll(CALLS[lang])) {
    if (++count > MAX_CALLS) break;
    const paren = m[0].trimEnd().endsWith("(");
    const close = paren ? ")" : ";\n}";
    const execForm = lang === "python" && /^(exec|spawn)/.test(m[1] ?? "");
    const args = argumentsAt(code, m.index + m[0].length, lang, close);
    const found = commandOf(
      args.map((a) => a.item),
      execForm,
    );
    if (found !== null) out.push(found);
  }
  return [...new Set(out)];
}

/** The language an interpreter word runs (`python3.12` is Python), or null. */
function langOf(word: string): Lang | null {
  const name = bin(word);
  return LANG[name] ?? LANG[name.replace(/[\d.]+$/, "")] ?? null;
}

/** A stage's command words, values only, redirections, assignments and wrappers removed. */
function stageArgv(raw: string[]): string[] {
  const words = stripRedirections(raw).map(shellWordValue);
  let start = 0;
  while (start < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[start]!)) start++;
  return unwrapCommandWrappers(words.slice(start)).argv;
}

/** The interpreter a stage runs and its inline code (`-c`, `-e`), or `stdin` when it reads its program there. */
function inlineCode(argv: string[]): { lang: Lang; code: string[] | "stdin" } | null {
  const lang = argv[0] === undefined ? null : langOf(argv[0]);
  if (!lang) return null;
  const flag = INLINE.get(bin(argv[0]!)) ?? INLINE.get(bin(argv[0]!).replace(/[\d.]+$/, ""));
  const args = argv.slice(1);
  const code = args.flatMap((a, i) => (flag?.test(a) && i + 1 < args.length ? [args[i + 1]!] : []));
  if (code.length > 0) return { lang, code };
  return args.every((a) => a === "-" || a.startsWith("-")) ? { lang, code: "stdin" } : null;
}

/** A stage's raw words split from its here-string operand (`<<< 'code'`), if it has one. */
function hereString(raw: string[]): { words: string[]; operand: string | null } {
  const at = raw.findIndex((w) => w.startsWith("<<<"));
  if (at < 0) return { words: raw, operand: null };
  const glued = raw[at]!.slice(3);
  const words = [...raw.slice(0, at), ...raw.slice(at + (glued ? 1 : 2))];
  return { words, operand: shellWordValue(glued || (raw[at + 1] ?? "")) };
}

/** `code` with the names it gives process calls written back to the plain ones. */
function plainNames(code: string, lang: Lang): string {
  if (code.length > 100_000) return code;
  return lang === "python" ? pythonNames(code) : lang === "node" ? nodeNames(code) : code;
}

/** Inline interpreter code in a command: its language and its text. */
export interface InlineProgram {
  lang: Lang;
  code: string;
}

/** `-c` / `-e` code and here-strings in each pipeline stage of `text`. */
function stagePrograms(text: string): InlineProgram[] {
  const out: InlineProgram[] = [];
  for (const stages of shellPipelines(text)) {
    for (const stage of stages) {
      const { words, operand } = hereString(shellWords(stage));
      const found = inlineCode(stageArgv(words));
      if (!found) continue;
      const stdin = operand === null ? [] : [operand];
      const code = found.code === "stdin" ? stdin : found.code;
      for (const c of code) out.push({ lang: found.lang, code: c });
    }
  }
  return out;
}

const HEREDOC = /(?<!<)<<(?!<)-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/;

/** The interpreter that runs a here-document opened on `line` (`python3 - <<EOF`, `cat <<EOF | node`). */
function heredocReader(line: string): Lang | null {
  for (const stages of shellPipelines(line)) {
    const at = stages.findIndex((s) => HEREDOC.test(s));
    if (at < 0) continue;
    const argv = stageArgv(shellWords(stages[at]!));
    const own = inlineCode(argv);
    if (own) return own.code === "stdin" ? own.lang : null;
    const next = stages[at + 1];
    if (bin(argv[0] ?? "") !== "cat" || next === undefined) return null;
    const piped = inlineCode(stageArgv(shellWords(next)));
    return piped?.code === "stdin" ? piped.lang : null;
  }
  return null;
}

/** Here-document bodies an interpreter reads as its program. */
function heredocPrograms(raw: string): InlineProgram[] {
  const out: InlineProgram[] = [];
  const lines = raw.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = HEREDOC.exec(lines[i]!);
    if (!m) continue;
    const delim = m[1] ?? m[2] ?? m[3] ?? "";
    const lang = heredocReader(lines[i]!);
    const body: string[] = [];
    while (++i < lines.length && lines[i]!.trim() !== delim) body.push(lines[i]!);
    if (lang) out.push({ lang, code: body.join("\n") });
  }
  return out;
}

/**
 * Each program inline interpreter code in `command` runs.
 * `command` is the text with data-only here-documents removed; `raw` is the full text, read only
 * for here-documents an interpreter runs.
 */
export function inlinePrograms(command: string, raw: string = command): InlineProgram[] {
  if (!command || command.length > 100_000 || raw.length > 100_000) return [];
  const out: InlineProgram[] = [];
  for (const text of [command, ...substitutionBodies(command)]) out.push(...stagePrograms(text));
  if (raw.includes("<<")) out.push(...heredocPrograms(raw));
  return out.map(({ lang, code }) => ({ lang, code: plainNames(code, lang) }));
}

/** Each command literal that inline interpreter code in `command` hands to a process call. */
export function interpreterSpawnLiterals(command: string, raw: string = command): string[] {
  return inlinePrograms(command, raw).flatMap((p) => spawnLiterals(p.code, p.lang));
}
