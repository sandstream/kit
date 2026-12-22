/**
 * A command typed in a shell that kit cannot read, because a variable or a substitution holds it.
 *
 * `eval "$X"`, `bash -c "$X"`, `eval "$(cat x)"` and `$CMD a` passed `gate-bash`, although each can
 * run any command kit refuses. The owner chose on 2026-12-21 that a typed command kit cannot read
 * is refused (kit-research `decision-sweep-2026-12-21`, A2; `install-gate-interp-computed` holds
 * the same for inline interpreter code). Values the command itself gives are written in first
 * (`install-gate-shell-vars`), so only what comes from elsewhere is left to refuse:
 *
 *   - the program of `eval`, `sh -c`, `sh <<<` or `echo … | sh` starts with an unknown value;
 *   - the command is an unknown value: `$CMD`, `"$BIN" --version`, `$(cat x) a`.
 *
 * Passes: a path that names its program (`"$HOME/bin/x"`, `$S/run.sh`); `sh "$F"`, where the shell
 * line is known and the script file is not, like `sh x.sh`; `eval "$(ssh-agent -s)"` and other
 * tools whose documented use is to print the shell's settings; `"$@"`, whose arguments stand in the
 * command and are read there (`install-gate-shell-calls`).
 *
 * Declared limits: an unknown value inside a known command (`bash -c "cd $D && ls"`, `ssh h "$X"`),
 * and text another program writes to a shell (`cat x | sh`).
 *
 * Read without execution. Pure.
 */
import { quoteWord } from "./install-gate-hooks.js";
import type { Refusal } from "./install-gate-next-step.js";
import { shellProgram } from "./install-gate-pipe-interp.js";
import { commandAt } from "./install-gate-shell-calls.js";
import { withoutTests } from "./install-gate-shell-tests.js";
import { resolvedTexts } from "./install-gate-shell-vars.js";
import { maskSubstitutions } from "./install-gate-substitutions.js";
import {
  shellPipelines,
  shellWords,
  shellWordValue,
  stripRedirections,
} from "./install-gate-words.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";

/** A leading `$X`, `${X…}`, backtick text or masked `$(…)`, up to the end of its word. */
const UNKNOWN =
  /^\s*(\$[A-Za-z_]\w*|\$\{[A-Za-z_!][^{}]{0,500}\}|`[^`]*`|\u0001(\d+)\u0001)(?=\s|$|[$\u0001])/;
/** Tools whose documented use is `eval "$(…)"`: they print settings for the shell. */
const PRINTS_SETTINGS =
  /^\s*(?:\S*\/)?(?:ssh-agent|dircolors|lesspipe|(?:brew|direnv|mise|asdf|fnm|pyenv|rbenv|nodenv|goenv|conda|mamba|micromamba|opam|luarocks|starship|zoxide|keychain|minikube|docker-machine|npm|kit)\s+[\w-])[^;|&`<>\n]*$/;

/** One command line, with its substitutions masked and their bodies. */
interface Line {
  bodies: readonly string[];
  /**
   * The start of a command string quoted in the typed command. Its shell or `eval` is judged where
   * it stands, and the operand of any other `<<<` or `-c` is data.
   */
  judged: boolean;
}

/** The unknown value `text` starts with, as typed, or null. */
function unknownStart(text: string, line: Line, evaluated = false): string | null {
  const m = UNKNOWN.exec(text);
  if (!m) return null;
  const body = m[2] === undefined ? undefined : line.bodies[Number(m[2])];
  if (body === undefined) return m[1]!;
  return evaluated && PRINTS_SETTINGS.test(body) ? null : `$(${body})`;
}

/** The words of one pipeline stage, and the here-string it reads. */
function stageOf(text: string): { argv: string[]; fed: string | undefined } {
  const words = shellWords(text);
  const own = words.slice(commandAt(words));
  const at = own.findIndex((w) => w.startsWith("<<<"));
  const fed = at < 0 ? undefined : own[at]!.slice(3) || own[at + 1];
  // `command -v $X` looks a name up and runs nothing.
  if (own[0] === "command" && /^-[vV]/.test(own[1] ?? "")) return { argv: [], fed: undefined };
  const { argv } = unwrapCommandWrappers(stripRedirections(at < 0 ? own : own.slice(0, at)));
  return { argv: argv.map(shellWordValue), fed: fed && shellWordValue(fed) };
}

/** The last word of `echo … ` or `printf …`, which the shell after it reads. */
function echoed(stage: string | undefined): string {
  const { argv } = stageOf(stage ?? "");
  return /^(?:echo|printf)$/.test(argv[0] ?? "") ? (argv.at(-1) ?? "") : "";
}

/** The program text a shell or `eval` stage runs, or null for any other command. */
function programOf(argv: readonly string[], fed: string | undefined, before?: string) {
  if (argv[0] === "eval") return argv.slice(1).join(" ");
  const shell = shellProgram(argv.map(quoteWord).join(" "));
  if (!shell) return null;
  if (shell.source === "stdin") return fed ?? echoed(before);
  if (typeof shell.source !== "number") return "";
  const inline = /^(?:-\w*c\w*|--command)$/.test(shell.args[shell.source - 1] ?? "");
  return inline ? (shell.args[shell.source] ?? "") : ""; // a script file is not read here
}

/** What the stage runs that kit cannot read, or null. */
function stageUnread(stages: readonly string[], k: number, line: Line): string | null {
  const text = stages[k]!;
  if (!/[$`\u0001]/.test(text) && !/[$`\u0001]/.test(stages[k - 1] ?? "")) return null;
  const { argv, fed } = stageOf(text);
  if (argv.length === 0) return null;
  const program = programOf(argv, fed, stages[k - 1]);
  if (program !== null) return unknownStart(program, line, argv[0] === "eval");
  if (line.judged) return null;
  return unknownStart(argv[0]!, line);
}

/** Every pipeline of `text` and of the substitutions in it, with what its placeholders stand for. */
function pipelinesOf(text: string): { stages: string[]; bodies: string[] }[] {
  const { masked, bodies } = maskSubstitutions(text, "$", (i) => `\u0001${i}\u0001`);
  return [masked, ...bodies]
    .map(withoutTests)
    .flatMap(shellPipelines)
    .map((stages) => ({ stages, bodies }));
}

/** The first command in `command` that kit cannot read, as typed, or null. */
export function unreadCommand(command: string): string | null {
  if (!/[$`]/.test(command)) return null;
  for (const { text, quoted } of resolvedTexts(command))
    for (const [i, { stages, bodies }] of pipelinesOf(text).entries())
      for (let k = 0; k < stages.length; k++) {
        const found = stageUnread(stages, k, { bodies, judged: quoted && i + k === 0 });
        if (found) return found;
      }
  return null;
}

/** The refusal for a command kit cannot read; `heredocs.command` has no data-only here-documents. */
export function computedCommandRefusal(heredocs: { command: string }): Refusal | null {
  const found = unreadCommand(heredocs.command);
  if (found === null) return null;
  const shown = found.length > 80 ? `${found.slice(0, 80)}…` : found;
  return {
    reason:
      `UNVERIFIED COMMAND: the shell runs what \`${shown}\` holds as a command, and kit cannot ` +
      "read it before it runs (fail-closed). Type the command itself, or set the variable to a " +
      "literal value in the same command.",
    refusal: "computed command in inline code",
  };
}
