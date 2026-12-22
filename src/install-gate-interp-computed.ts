/**
 * A process call in inline interpreter code whose command is computed, so kit cannot read it.
 *
 * `python3 -c "import os; os.system('git push --force')"` was refused and
 * `python3 -c 'import os,sys; os.system(sys.argv[1])' 'git push --force'` passed. The owner chose
 * on 2026-12-21 that `gate-bash` refuses a command kit cannot read (kit-research
 * `decision-sweep-2026-12-21`, A2). Every word the call runs must be a literal: a variable, an
 * f-string, a string with a substitution, a concatenation, a call or a spread is refused, and so
 * is a list with one such word, since that word can be `--force`. The interpreter's own path
 * (`sys.executable`, `process.execPath`, `$^X`) and `'a b'.split()` count as literals.
 *
 * Inline code that starts no process passes. Strings and comments are not told apart from code in
 * Python and Node: `x=/[/*]/` opens no comment and `/"/` no string, so a reader short of the
 * language's own would skip a real call, and text that spells out a computed process call is rare. To
 * tell a call from other uses of its name:
 *   - Node: `exec` is also what a regular expression has (`/x/.exec(line)`), so it counts only on
 *     the `child_process` module or as a bare name, and only when the code names `child_process`.
 *   - Perl and Ruby: `system` and `exec` are also words in a pattern or a sentence
 *     (`s/the system $x/y/`), so a call without parentheses, and backticks, count unless the same
 *     statement opened a quote, a pattern or a comment before them (`mayBeCode`).
 *
 * Code past `MAX_CODE` characters or `MAX_CALLS` calls is refused unread: nothing passes because it
 * is long, and the hook stays inside its time limit. The names
 * of `install-gate-interp-names` are written in first and can make code longer than the command.
 *
 * Declared limits: a call reached through a variable or `getattr`, or in code built as text; a
 * literal shell fed computed input (`subprocess.run(['sh'], input=x)`); process calls outside the
 * lists in `install-gate-interp-spawn` (`pty.spawn`, `asyncio.create_subprocess_shell`, Perl's
 * `open(F, "x|")`); code the shell itself computes (`python3 -c "$CODE"`); a program in a file.
 *
 * Read without execution. Pure.
 */
import {
  argumentsAt,
  CALLS,
  MAX_ARGUMENTS,
  MAX_CALLS,
  inlinePrograms,
  INTERPOLATES,
  quotedCommands,
  type Argument,
  type Lang,
} from "./install-gate-interp-spawn.js";
import { nodeModuleNames, nodeNames } from "./install-gate-interp-names.js";
import type { Refusal } from "./install-gate-next-step.js";

/** What a Perl or Ruby expression can follow: an operator, an opening bracket, or one of these words. */
const EXPRESSION =
  /(?:^|[\n;{}(,=!?:.+*%<>|&^~[\\-]|\b(?:and|or|not|xor|if|unless|while|until|return|do|then|else|begin|my|print|say|puts|p|chomp|warn|die|raise|exit|eval|defined|int|length|split|join|in|scalar|eq|ne|lt|gt|le|ge|cmp|x)\s)[ \t]*$/;
/** Is a quote open at the end of `statement`, or did a pattern or a comment start in it? */
const opensText = (statement: string): boolean =>
  /[/#]/.test(statement) || ["'", '"', "`"].some((q) => statement.split(q).length % 2 === 0);

/**
 * Perl and Ruby: can the word at `at` be code? It is taken for text only when it cannot start an
 * expression, and a quote is open before it or its statement holds a `/` or `#` (`s/a system $x/…/`).
 */
function mayBeCode(code: string, at: number): boolean {
  if (EXPRESSION.test(textBefore(code, at, /[ \t]/))) return true;
  let from = at;
  while (from > 0 && !/[;\n{}]/.test(code[from - 1]!)) from--;
  return !opensText(code.slice(from, at));
}

/** The 40 characters before `at`, any run of `blank` right before it read as one space. */
function textBefore(code: string, at: number, blank = /\s/): string {
  let end = at;
  while (end > 0 && blank.test(code[end - 1]!)) end--;
  return code.slice(Math.max(0, end - 40), end) + (end < at ? " " : "");
}

/** Perl and Ruby: is `m` a call, not a word in a regular expression or a sentence? */
function perlRubyCall(code: string, m: Call): boolean {
  if (/(?:\bdef|\bsub) $/.test(textBefore(code, m.index))) return false;
  const after = code.slice(m.index + m[0].length);
  if (m[0].trimEnd().endsWith("(")) return !opensPattern(textBefore(code, m.index, /(?!)/));
  const argument =
    /^(?:["'$@{[`%]|(?!(?:if|unless|or|and|do|end|then|else)\b)\w+\s*(?:$|[\n;,)}]))/;
  return mayBeCode(code, m.index) && argument.test(after);
}

/** Does `before` end where a pattern starts (`/system(a|b)/`, `s/^system(`)? `1/` is a division. */
const opensPattern = (before: string): boolean =>
  /[/|({]\^$/.test(before) ||
  (/(?:^|[\s({,;=!~&|?:]|\b(?:s|m|y|tr|qr))\/$/.test(before) &&
    !/(?:\$\w+|\b\d+|[)\]}])\s*\/$/.test(before));

/** The name a method is called on: `cp` in `cp?.exec(`, `child_process` in `(child_process).exec(`. */
function receiverName(code: string, at: number): string | undefined {
  let end = at;
  while (end > 0 && /[\s.?)]/.test(code[end - 1]!)) end--;
  let from = end;
  while (from > 0 && /[\w$.]/.test(code[from - 1]!)) from--;
  return code.slice(from, end);
}

/** Node: a `child_process` call, not a regular expression's `exec` or a method of that name. */
function nodeCall(code: string, m: Call, modules: ReadonlySet<string>): boolean {
  const before = textBefore(code, m.index).trimEnd();
  const receiver = before.endsWith(".") ? receiverName(code, m.index) : undefined;
  if (receiver === "Bun") return true;
  if (modules.size === 0 || /\bfunction$/.test(before)) return false;
  return receiver === undefined || !/^exec\s*\($/.test(m[0]) || modules.has(receiver);
}

const isLiteral = (a: Argument | undefined): boolean => a !== undefined && a.item !== null;

/** Python: the arguments that name the command, with `args=` read as the first. */
function pythonCommand(name: string, args: Argument[]): (Argument | undefined)[] {
  const positional = args.filter((a) => !/^\w+\s*=(?!=)/.test(a.text));
  if (!/^(?:exec|spawn)/.test(name)) return positional.slice(0, 1);
  const argv = name.startsWith("spawn") ? positional.slice(1) : positional;
  if (/^(?:exec|spawn)v/.test(name)) return [argv[0], argv[1]];
  return name.endsWith("e") ? argv.slice(0, -1) : argv;
}

/** A Ruby option or environment (`chdir: d`, `{ 'A' => x }`), not a word of the command. */
const RUBY_OPTION = /^(?:\w+:(?!:)|:\w+\s*=>|\{)/;
/** Node options or a callback after the program: no arguments of the program. */
const NODE_OPTIONS = /^(?:\{|function\b|(?:async\s*)?(?:\([^()]*\)|\w+)\s*=>)/;

/** Node: the program, and its argument list when the call takes one. */
function nodeCommand(name: string, args: Argument[]): Argument[] {
  const program = args.slice(0, /^exec(?:Sync)?$/.test(name) ? 1 : 2);
  return program.filter((a, i) => i === 0 || !NODE_OPTIONS.test(a.text));
}

/** Ruby: every word that is not an option; `IO.popen` takes its command first. */
function rubyCommand(name: string, args: Argument[]): Argument[] {
  const words = args.filter((a) => !RUBY_OPTION.test(a.text));
  return name === "IO.popen" ? words.slice(0, 1) : words;
}

/** The arguments of a call that must all be literals for kit to read its command. */
const COMMAND: Record<Lang, (name: string, args: Argument[]) => (Argument | undefined)[]> = {
  python: (name, args) => pythonCommand(name.replace(/^\w+\./, ""), args),
  node: nodeCommand,
  perl: (_name, args) => args,
  ruby: rubyCommand,
  php: (_name, args) => args.slice(0, 1),
};

/** `args=['ls']`: the value of a keyword that names the command, read as a positional argument. */
const unnamed = (code: string) => code.replace(/([(,]\s*)(?:args|cmd|command)\s*=(?!=)\s*/g, "$1");

type Call = RegExpMatchArray & { index: number };

/** Is `m` a process call, and not another thing of that name? `modules` name Node's process module. */
function isCall(code: string, m: Call, lang: Lang, modules: ReadonlySet<string>): boolean {
  if (lang === "perl" || lang === "ruby") return perlRubyCall(code, m);
  // A bare `system(` is a call only after `from os import *`: other imports are written back to
  // `os.system(` by `install-gate-interp-names`.
  if (lang === "python") return m[0].includes(".") || /\bimport\s*\*/.test(code);
  return lang !== "node" || nodeCall(code, m, modules);
}

/** Is the command of this call computed? With no arguments (`platform.system()`) there is none. */
function isComputed(code: string, m: Call, name: string, lang: Lang): boolean {
  const close = m[0].trimEnd().endsWith("(") ? ")" : ";\n}";
  const args = argumentsAt(code, m.index + m[0].length, lang, close);
  return (
    args.length >= MAX_ARGUMENTS || (args.length > 0 && !COMMAND[lang](name, args).every(isLiteral))
  );
}

/** The longest code, and the longest command, that is read. */
const MAX_CODE = 100_000;
const TOO_LONG = `code over ${MAX_CODE} characters`;
const TOO_MANY = `more than ${MAX_CALLS} process calls`;
const NAMES_INTERPRETER = /\b(?:python|pypy|node|bun|deno|perl|ruby|php)/;

/** The first process call in `source` whose command kit cannot read, by name, or null. */
export function computedSpawn(source: string, lang: Lang): string | null {
  if (source.length > MAX_CODE) return TOO_LONG;
  const code = lang === "python" ? unnamed(source) : lang === "node" ? nodeNames(source) : source;
  const quoted = quotedCommands(code, lang);
  if (quoted.length > MAX_CALLS) return TOO_MANY;
  const run = quoted.some((c) => INTERPOLATES[lang]!.test(c.text) && mayBeCode(code, c.index));
  if (run) return "backticks";
  const modules =
    lang === "node" && code.includes("child_process") ? nodeModuleNames(code) : new Set<string>();
  let count = 0;
  for (const m of code.matchAll(CALLS[lang])) {
    if (++count > MAX_CALLS) return TOO_MANY;
    const name = m[0].replace(/\s*\(?$/, "").trim();
    if (isCall(code, m, lang, modules) && isComputed(code, m, name, lang)) return name;
  }
  return null;
}

/**
 * The refusal for inline code in a command that hands a process call a computed command, or null.
 * `texts` are the commands a shell runs in it (`shellRunTexts`); `raw` is the full command, read
 * for the here-documents an interpreter runs.
 */
export function computedSpawnRefusal(texts: readonly string[], raw: string): Refusal | null {
  // `inlinePrograms` reads nothing past the bound, so a longer command that names one is unread.
  if ([raw, ...texts].some((t) => t.length > MAX_CODE && NAMES_INTERPRETER.test(t)))
    return refusal(TOO_LONG, "interpreter");
  // `raw` holds data-only here-documents too, so it is read only for the ones an interpreter runs.
  const programs = texts.flatMap((t, i) => inlinePrograms(t, i === 0 ? raw : t));
  for (const { lang, code } of programs) {
    const name = computedSpawn(code, lang);
    if (name !== null) return refusal(name, lang);
  }
  return null;
}

function refusal(name: string, lang: string): Refusal {
  const why =
    name === TOO_LONG || name === TOO_MANY
      ? "is too long for kit to read"
      : "runs a command that is computed (a variable, an interpolation or a call, not a literal), " +
        "and kit cannot read it";
  return {
    reason: `UNVERIFIED COMMAND: ${name} in inline ${lang} code ${why} before it runs (fail-closed).`,
    refusal: "computed command in inline code",
  };
}
