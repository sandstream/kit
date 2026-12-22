/**
 * A literal that `echo` or `printf` pipes into a shell, which runs it as its program.
 *
 * `bash <<< '<cmd>'` was refused and `echo '<cmd>' | bash` passed: the here-string's operand is
 * read as a command, the same text written to a pipe was not (kit-research
 * `owasp-personal-agents-adversa-deny-wrap-vs-kit`). The shell runs both the same way, so the
 * piped literal is handed to every check as a command text, beside the command itself.
 *
 * The literal is read as the here-string's operand is: its shell word value, quotes removed and
 * nothing expanded, so `$X` and `$(…)` stay text, exactly as they do after `<<<`. `echo -e` and
 * `printf` escapes (`\n`, `\t`, `\\`) are applied, and `printf`'s `%s` takes its arguments; a
 * format with any other conversion is not read. Only the stage right before the shell counts:
 * `echo … | tr … | sh` runs text the gate cannot know.
 *
 * `xargs … sh -c` with nothing after `-c` appends the piped text as the program, so it counts
 * too, unless `-I` / `-i` places it somewhere else. Without `-0` xargs splits the text into
 * words first, so reading it whole can refuse more than the shell runs, never less.
 *
 * Read without execution. Pure.
 */
import { bin, quoteWord } from "./install-gate-hooks.js";
import { shellProgram } from "./install-gate-pipe-interp.js";
import {
  shellPipelines,
  shellWords,
  shellWordValue,
  stripRedirections,
  substitutionBodies,
} from "./install-gate-words.js";

/** A stage's words, values only, redirections and leading assignments removed. */
function stageWords(text: string): string[] {
  const words = stripRedirections(shellWords(text));
  let start = 0;
  while (start < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[start]!)) start++;
  return words.slice(start).map(shellWordValue);
}

/** `echo -e` and `printf` escapes that can change what the shell reads. */
function unescape(text: string): string {
  return text.replace(/\\([ntr\\])/g, (_m, c: string) =>
    c === "n" ? "\n" : c === "t" ? "\t" : c === "r" ? "\r" : "\\",
  );
}

function echoText(args: string[]): string {
  let i = 0;
  let escapes = false;
  while (i < args.length && /^-[neE]+$/.test(args[i]!)) escapes ||= args[i++]!.includes("e");
  const text = args.slice(i).join(" ");
  return escapes ? unescape(text) : text;
}

function printfText(args: string[]): string | null {
  const [format, ...rest] = args[0] === "--" ? args.slice(1) : args;
  if (format === undefined || format.replace(/%[%s]/g, "").includes("%")) return null;
  let out = "";
  let k = 0;
  do {
    out += format.replace(/%([%s])/g, (_m, c: string) => (c === "%" ? "%" : (rest[k++] ?? "")));
  } while (k < rest.length && format.includes("%s"));
  return unescape(out);
}

/** The text `echo` or `printf` writes for these argument values, or null for another command. */
export function printedText(name: string, args: string[]): string | null {
  if (name === "echo") return echoText(args);
  return name === "printf" ? printfText(args) : null;
}

/** The text an `echo` or `printf` stage writes, or null for any other stage. */
function literalOf(text: string): string | null {
  const [head, ...args] = stageWords(text);
  return head === undefined ? null : printedText(bin(head), args);
}

const XARGS_VALUE = /^-[dEILnPsa]$/;

/** `xargs [-0 …] sh -c`: the piped text becomes the `-c` program. */
function xargsShell(words: string[]): boolean {
  let i = 1;
  while (i < words.length && words[i]!.startsWith("-")) {
    if (/^-(I|i|-replace)/.test(words[i]!)) return false;
    i += XARGS_VALUE.test(words[i]!) ? 2 : 1;
  }
  const inner = words.slice(i);
  const shell = shellProgram(inner.map(quoteWord).join(" "));
  return shell !== null && shell.source === shell.args.length;
}

/** Does this stage run what is piped into it as a shell program? */
function runsPipe(text: string): boolean {
  if (shellProgram(text)?.source === "stdin") return true;
  const words = stageWords(text);
  return words.length > 0 && bin(words[0]!) === "xargs" && xargsShell(words);
}

/** Each literal `command` pipes from `echo` or `printf` straight into a shell. */
export function pipedShellLiterals(command: string): string[] {
  const out: string[] = [];
  if (!command || command.length > 100_000) return out;
  for (const text of [command, ...substitutionBodies(command)]) {
    for (const stages of shellPipelines(text)) {
      for (let i = 1; i < stages.length; i++) {
        const literal = literalOf(stages[i - 1]!);
        if (literal !== null && runsPipe(stages[i]!)) out.push(literal);
      }
    }
  }
  return out;
}
