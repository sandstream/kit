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
 * Inline code that starts no process passes. To tell a call from text that looks like one:
 *   - Python and Node: a match inside a string or a comment is text. An f-string and a template
 *     are read, because the code in their braces runs.
 *   - Node: `exec` is also what a regular expression has (`/x/.exec(line)`), so it counts only on
 *     the `child_process` module or as a bare name, and only when the code names `child_process`.
 *   - Perl and Ruby: `system` and `exec` are also words in a regular expression (`s/system x/y/`),
 *     so a call without parentheses, and backticks, count only where an expression can start.
 *
 * Code past `MAX_CODE` characters is refused unread: nothing passes because it is long. The names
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
  inlinePrograms,
  INTERPOLATES,
  quotedCommands,
  stringEnd,
  type Argument,
  type Lang,
} from "./install-gate-interp-spawn.js";
import { endsInNodeModule, nodeModuleNames } from "./install-gate-interp-names.js";
import type { Refusal } from "./install-gate-next-step.js";

/** Is the string at `i` an f-string, whose braces hold code that runs? */
const formatted = (code: string, i: number): boolean =>
  /(?<!\w)[rRbB]?[fF][rRbB]?$/.test(code.slice(Math.max(0, i - 3), i));

/** The end of the string or comment that starts at `i`, or -1. */
function textEnd(code: string, i: number, lang: Lang): number {
  if (code[i] === "'" || code[i] === '"') return quotedEnd(code, i, lang);
  const comment = lang === "python" ? /#[^\n]*/y : /\/\/[^\n]*|\/\*[\s\S]*?\*\//y;
  comment.lastIndex = i;
  return comment.test(code) ? comment.lastIndex : -1;
}

/** The strings and comments of Python or Node code, as [start, end) pairs, in order. */
function textRanges(code: string, lang: Lang): [number, number][] {
  const out: [number, number][] = [];
  for (let i = 0; i < code.length; i++) {
    const end = textEnd(code, i, lang);
    if (end <= i) continue;
    if (lang !== "python" || !formatted(code, i)) out.push([i, end]);
    i = end - 1;
  }
  return out;
}

/** The end of the string at `i`, or -1: a string in single quotes never spans a line. */
function quotedEnd(code: string, i: number, lang: Lang): number {
  const end = stringEnd(code, i);
  const triple = lang === "python" && code.startsWith(code[i]!.repeat(3), i);
  return triple || !/(?<!\\)\n/.test(code.slice(i, end)) ? end : -1;
}

/** Can a Perl or Ruby expression start here, given the text before it? */
const EXPRESSION =
  /(?:^|[\n;{}(,=!?:]|&&|\|\||\b(?:and|or|not|if|unless|while|until|return|do|then|else|begin|my|print|say|puts|p|chomp|die|split|join|in|scalar)\s)[ \t]*$/;
const startsExpression = (code: string, at: number) =>
  EXPRESSION.test(
    code
      .slice(0, at)
      .replace(/[ \t]+$/, " ")
      .slice(-40),
  );

/** Perl and Ruby: is `m` a call, not a word in a regular expression or a sentence? */
function perlRubyCall(code: string, m: Call): boolean {
  if (/(?:\bdef|\bsub)\s+$/.test(code.slice(0, m.index))) return false;
  const after = code.slice(m.index + m[0].length);
  if (m[0].trimEnd().endsWith("(")) return !/[/|^"'\\]/.test(code[m.index - 1] ?? "");
  const argument =
    /^(?:["'$@{[`%]|(?!(?:if|unless|or|and|do|end|then|else)\b)\w+\s*(?:$|[\n;,)}]))/;
  return startsExpression(code, m.index) && argument.test(after);
}

/** Node: a `child_process` call, not a regular expression's `exec` or a method of that name. */
function nodeCall(code: string, m: Call): boolean {
  const before = code.slice(0, m.index);
  if (/(?:^|[^\w$.])Bun\s*\.\s*$/.test(before)) return true;
  if (!code.includes("child_process") || /\bfunction\s+$/.test(before)) return false;
  if (!before.trimEnd().endsWith(".") || !/^exec\s*\($/.test(m[0])) return true;
  const receiver = before
    .trimEnd()
    .replace(/\??\.$/, "")
    .trimEnd();
  const name = /(?<![\w$.])(\w+)$/.exec(receiver)?.[1];
  return endsInNodeModule(receiver) || (name !== undefined && nodeModuleNames(code).has(name));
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

/** Is `m` a process call, and not text or another thing of that name? */
function isCall(code: string, m: Call, lang: Lang, text: readonly [number, number][]): boolean {
  if (lang === "perl" || lang === "ruby") return perlRubyCall(code, m);
  if (text.some(([from, to]) => m.index >= from && m.index < to)) return false;
  return lang !== "node" || nodeCall(code, m);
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
const NAMES_INTERPRETER = /\b(?:python|pypy|node|bun|deno|perl|ruby|php)/;

/** The first process call in `source` whose command kit cannot read, by name, or null. */
export function computedSpawn(source: string, lang: Lang): string | null {
  if (source.length > MAX_CODE) return TOO_LONG;
  const code = lang === "python" ? unnamed(source) : source;
  const run = quotedCommands(code, lang).some(
    (c) => INTERPOLATES[lang]!.test(c.text) && startsExpression(code, c.index),
  );
  if (run) return "backticks";
  let text: [number, number][] | undefined;
  for (const m of code.matchAll(CALLS[lang])) {
    text ??= lang === "python" || lang === "node" ? textRanges(code, lang) : [];
    const name = m[0].replace(/\s*\(?$/, "").trim();
    if (isCall(code, m, lang, text) && isComputed(code, m, name, lang)) return name;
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
    name === TOO_LONG
      ? "is too long for kit to read"
      : "runs a command that is computed (a variable, an interpolation or a call, not a literal), " +
        "and kit cannot read it";
  return {
    reason: `UNVERIFIED COMMAND: ${name} in inline ${lang} code ${why} before it runs (fail-closed).`,
    refusal: "computed command in inline code",
  };
}
