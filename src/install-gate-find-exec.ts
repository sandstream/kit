/**
 * `find … -exec <cmd …> ;` runs `<cmd …>`: the commands a `find` action carries.
 *
 * `find` is a carrier like `env` or `xargs`: `-exec`, `-execdir`, `-ok` and `-okdir` run the words
 * after them, up to a `;` word (`\;` or `';'` in the shell) or a `+` right after `{}`. gate-bash read
 * `find` as the command, so `find . -maxdepth 0 -exec git push --force origin main \;` passed with
 * exit 0 (kit-research `owasp-personal-agents-adversa-deny-wrap-vs-kit`). `withFindExec` gates each
 * carried command as if it were typed on its own; a refusal of any of them refuses the whole.
 *
 * The `{}` placeholder stays a word: it is a path `find` matched, which the gate cannot know. A
 * clause without its terminator is read to the end of the command (fail-closed: `find` would error,
 * but reading more can only block more). Read without execution. Pure, apart from the gate it calls.
 */
import { bin, MAX_DEPTH, quoteWord, SHELLS } from "./install-gate-hooks.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import {
  shellSegments,
  shellWords,
  shellWordValue,
  substitutionBodies,
} from "./install-gate-words.js";

const ACTIONS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** The argv of each `-exec`-style clause in `find`'s arguments, in order. */
export function findExecClauses(args: readonly string[]): string[][] {
  const out: string[][] = [];
  let i = 0;
  while (i < args.length) {
    if (!ACTIONS.has(args[i]!)) {
      i++;
      continue;
    }
    let end = i + 1;
    while (end < args.length && !terminates(args, end)) end++;
    const clause = args.slice(i + 1, end);
    if (clause.length > 0) out.push(clause);
    i = end + 1;
  }
  return out;
}

/** `;` ends a clause; `+` ends it only right after `{}`, as `find` reads it. */
function terminates(args: readonly string[], k: number): boolean {
  return args[k] === ";" || (args[k] === "+" && args[k - 1] === "{}");
}

/** The words of one segment after leading assignments and the wrappers the gate knows. */
function segmentArgv(segment: string): string[] {
  const words = shellWords(segment).map(shellWordValue);
  let i = 0;
  while (i < words.length && ASSIGNMENT.test(words[i]!)) i++;
  return unwrapCommandWrappers(words.slice(i)).argv;
}

/**
 * Every command a `find` action in `command` runs, as a command string, including those behind a
 * shell's `-c` string, a `$(…)` body, and a `find` inside another `find`'s clause. Pure.
 */
export function findExecCommands(command: string, depth = 0): string[] {
  if (depth > MAX_DEPTH || !command.includes("find")) return [];
  const out: string[] = [];
  for (const segment of shellSegments(command)) out.push(...segmentCommands(segment, depth));
  for (const body of substitutionBodies(command)) out.push(...findExecCommands(body, depth + 1));
  return out;
}

/** One segment: a `find`'s clauses, or the command strings a shell or `eval` runs. */
function segmentCommands(segment: string, depth: number): string[] {
  const argv = segmentArgv(segment);
  const head = bin(argv[0] ?? "");
  if (head === "find") {
    return findExecClauses(argv.slice(1)).flatMap((clause) => {
      const inner = clause.map(quoteWord).join(" ");
      return [inner, ...findExecCommands(inner, depth + 1)];
    });
  }
  if (!SHELLS.has(head) && head !== "eval") return [];
  return argv
    .slice(1)
    .filter((a) => /\s/.test(a))
    .flatMap((a) => findExecCommands(a, depth + 1));
}

/**
 * Gate `command`, then each command a `find` action in it runs. The first refusal wins; with none,
 * the verdict on `command` itself stands.
 */
export async function withFindExec<V extends { block?: boolean }>(
  command: string,
  gate: (command: string) => Promise<V>,
): Promise<V> {
  const verdict = await gate(command);
  if (verdict.block) return verdict;
  for (const inner of findExecCommands(command)) {
    const carried = await gate(inner);
    if (carried.block) return carried;
  }
  return verdict;
}
