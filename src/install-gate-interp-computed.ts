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
  inlinePrograms,
  INTERPOLATES,
  quotedCommands,
  stringEnd,
  type Argument,
  type Lang,
} from "./install-gate-interp-spawn.js";
import { endsInNodeModule, nodeModuleNames } from "./install-gate-interp-names.js";
import type { Refusal } from "./install-gate-next-step.js";

/** The strings and comments of Python or Node code, as [start, end) pairs, in order. */
function textRanges(code: string, lang: Lang): [number, number][] {
  const out: [number, number][] = [];
  const comment = lang === "python" ? /^#[^\n]*/ : /^(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/)/;
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    let end = -1;
    if (c === "'" || c === '"') end = quotedEnd(code, i, lang);
    else if (c === "#" || c === "/") end = i + (comment.exec(code.slice(i))?.[0].length ?? -i - 1);
    if (end <= i) continue;
    const runs = lang === "python" && /(?<!\w)[rRbB]?[fF][rRbB]?$/.test(code.slice(0, i).slice(-3));
    if (!runs) out.push([i, end]);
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
  EXPRESSION.test(code.slice(Math.max(0, at - 40), at));

/** Perl and Ruby: is `m` a call, not a word in a regular expression or a sentence? */
function perlRubyCall(code: string, m: RegExpMatchArray & { index: number }): boolean {
  if (/(?:\bdef|\bsub)\s+$/.test(code.slice(0, m.index))) return false;
  const after = code.slice(m.index + m[0].length);
  if (m[0].trimEnd().endsWith("(")) return !/[/|^"'\\]/.test(code[m.index - 1] ?? "");
  const argument =
    /^(?:["'$@{[`%]|(?!(?:if|unless|or|and|do|end|then|else)\b)\w+\s*(?:$|[\n;,)}]))/;
  return startsExpression(code, m.index) && argument.test(after);
}

/** Node: a `child_process` call, not a regular expression's `exec` or a method of that name. */
function nodeCall(code: string, m: RegExpMatchArray & { index: number }): boolean {
  const before = code.slice(0, m.index);
  if (/(?:^|[^\w$.])Bun\s*\.\s*$/.test(before)) return true;
  if (!code.includes("child_process") || /\bfunction\s+$/.test(before)) return false;
  if (!before.trimEnd().endsWith(".") || !/^exec\s*\($/.test(m[0])) return true;
  const receiver = before.trimEnd().replace(/\??\.$/, "");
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

/** The arguments of a call that must all be literals for kit to read its command. */
function commandArguments(name: string, args: Argument[], lang: Lang): (Argument | undefined)[] {
  if (lang === "python") return pythonCommand(name.replace(/^\w+\./, ""), args);
  if (lang === "php") return args.slice(0, 1);
  if (lang === "node") {
    const program = args.slice(0, /^exec(?:Sync)?$/.test(name) ? 1 : 2);
    return program.filter((a, i) => i === 0 || !NODE_OPTIONS.test(a.text));
  }
  if (lang === "perl") return args;
  const words = args.filter((a) => !RUBY_OPTION.test(a.text));
  return name === "IO.popen" ? words.slice(0, 1) : words;
}

/** `args=['ls']`: the value of a keyword that names the command, read as a positional argument. */
const unnamed = (code: string) => code.replace(/([(,]\s*)(?:args|cmd|command)\s*=(?!=)\s*/g, "$1");

/** The process calls in `code` whose command is computed, by name. */
export function computedSpawns(source: string, lang: Lang): string[] {
  if (!source || source.length > 100_000) return [];
  const code = lang === "python" ? unnamed(source) : source;
  const out: string[] = [];
  for (const c of quotedCommands(code, lang))
    if (INTERPOLATES[lang]!.test(c.text) && startsExpression(code, c.index)) out.push("backticks");
  const text = lang === "python" || lang === "node" ? textRanges(code, lang) : [];
  for (const m of code.matchAll(CALLS[lang])) {
    if (text.some(([from, to]) => m.index >= from && m.index < to)) continue;
    if (lang === "node" && !nodeCall(code, m)) continue;
    if ((lang === "perl" || lang === "ruby") && !perlRubyCall(code, m)) continue;
    const name = m[0].replace(/\s*\(?$/, "").trim();
    const close = m[0].trimEnd().endsWith("(") ? ")" : ";\n}";
    const args = argumentsAt(code, m.index + m[0].length, lang, close);
    if (args.length === 0) continue; // `platform.system()`, `exec()`: no command is given
    if (!commandArguments(name, args, lang).every(isLiteral)) out.push(name);
  }
  return [...new Set(out)];
}

/**
 * The refusal for inline code in a command that hands a process call a computed command, or null.
 * `texts` are the commands a shell runs in it (`shellRunTexts`); `raw` is the full command, read
 * for the here-documents an interpreter runs.
 */
export function computedSpawnRefusal(texts: readonly string[], raw: string): Refusal | null {
  // `raw` holds data-only here-documents too, so it is read only for the ones an interpreter runs.
  const programs = texts.flatMap((t, i) => inlinePrograms(t, i === 0 ? raw : t));
  for (const { lang, code } of programs) {
    const [name] = computedSpawns(code, lang);
    if (name === undefined) continue;
    return {
      reason:
        `UNVERIFIED COMMAND: ${name} in inline ${lang} code runs a command that is computed (a ` +
        "variable, an interpolation or a call, not a literal), and kit cannot read it before it " +
        "runs (fail-closed).",
      refusal: "computed command in inline code",
    };
  }
  return null;
}
