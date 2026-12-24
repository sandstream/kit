/**
 * An install, or `curl … | sh`, behind a first word the gate does not know.
 *
 * The gate strips the wrappers it knows (`PREFIX_BINS`) and reads the command they run. Any other
 * first word is the command, so `<wrapper> npm install <pkg>` passed `gate-bash` with exit 0 and
 * no output (kit-research `100x-engineer-skill-vs-kit`). The owner chose to warn, not refuse: a
 * refusal would also stop every tool that merely names an install in its arguments. The warning
 * names the unknown first word and the install it may run, on the allow and on any refusal.
 *
 * Read without execution. Pure.
 */
import { binBase } from "./install-gate-flags.js";
import { MAX_DEPTH } from "./install-gate-hooks.js";
import { launches } from "./install-gate-launchers.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import {
  shellPipelines,
  shellWords,
  shellWordValue,
  substitutionBodies,
} from "./install-gate-words.js";

/** Install subcommands per manager. A match is one of these within the next three words. */
const INSTALLS: Record<string, ReadonlySet<string>> = {
  npm: new Set(["install", "i", "add"]),
  pnpm: new Set(["install", "i", "add"]),
  yarn: new Set(["install", "add"]),
  bun: new Set(["install", "i", "add"]),
  pip: new Set(["install"]),
  pip3: new Set(["install"]),
  pipx: new Set(["install"]),
  uv: new Set(["install", "add"]),
  gem: new Set(["install"]),
  cargo: new Set(["install"]),
  go: new Set(["install", "get"]),
  brew: new Set(["install"]),
};
const FETCHERS = new Set(["curl", "wget"]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"]);
/**
 * First words that print, search or document text rather than run it (`echo npm install x`), and
 * runners and shells whose command the gate already reads.
 */
const NOT_WRAPPERS = new Set([
  "echo",
  "printf",
  "man",
  "help",
  "which",
  "type",
  "whatis",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "kit",
  "xargs",
  "eval",
  "npx",
  "bunx",
  "pnpx",
  ...SHELLS,
  ...Object.keys(INSTALLS),
]);
const MAX_SHOWN = 80;

/** A stage's argv after `NAME=value` assignments and the wrappers the gate knows. */
function argvOf(stage: string): string[] {
  const words = shellWords(stage).map(shellWordValue);
  let start = 0;
  while (start < words.length && /^[^\s=-][^\s=]*=/.test(words[start]!)) start++;
  return unwrapCommandWrappers(words.slice(start)).argv;
}

/** The index of the install manager in `argv` after its first word, or -1. */
function installAt(argv: readonly string[]): number {
  for (let k = 1; k < argv.length; k++) {
    const verbs = INSTALLS[binBase(argv[k]!)];
    if (verbs && argv.slice(k + 1, k + 4).some((w) => verbs.has(w))) return k;
  }
  return -1;
}

/** The index of a word in `names` in `argv`, or -1. */
function wordAt(argv: readonly string[], names: ReadonlySet<string>): number {
  return argv.findIndex((w) => names.has(binBase(w)));
}

const unknownHead = (argv: readonly string[]) =>
  argv.length > 1 && !NOT_WRAPPERS.has(binBase(argv[0]!)) && !launches(argv);

function shown(words: readonly string[]): string {
  const text = words.join(" ");
  return text.length > MAX_SHOWN ? `${text.slice(0, MAX_SHOWN)}…` : text;
}

function warning(wrapper: string, install: string): string {
  return (
    `unknown command wrapper "${wrapper}" in front of "${install}": kit does not read what ` +
    `${wrapper} runs, so this install was not gated (warning only)`
  );
}

/** `<fetcher> … | <shell>` where either side sits behind an unknown first word. */
function pipedScript(stages: string[][]): string | null {
  const fetch = stages.findIndex((argv) => wordAt(argv, FETCHERS) >= 0);
  if (fetch < 0) return null;
  const source = stages[fetch]!;
  const f = wordAt(source, FETCHERS);
  for (const argv of stages.slice(fetch + 1)) {
    const s = wordAt(argv, SHELLS);
    if (s < 0) continue;
    const behind = [s > 0 ? argv : [], f > 0 ? source : []].find(unknownHead);
    if (!behind) continue;
    return warning(binBase(behind[0]!), `${binBase(source[f]!)} … | ${binBase(argv[s]!)}`);
  }
  return null;
}

/** The script a shell runs from `-c` (`bash -lc '…'`, Codex's argv form), or null. */
function shellScript(argv: readonly string[]): string | null {
  if (!SHELLS.has(binBase(argv[0] ?? ""))) return null;
  const c = argv.findIndex((w, j) => j > 0 && /^-[A-Za-z]*c[A-Za-z]*$/.test(w));
  return c > 0 ? (argv[c + 1] ?? null) : null;
}

/** One pipeline's warnings; a shell's `-c` script is read as a command of its own. */
function scanPipeline(pipeline: string[], depth: number, found: string[]): void {
  const stages = pipeline.map(argvOf);
  for (const argv of stages) {
    const script = depth < MAX_DEPTH ? shellScript(argv) : null;
    if (script) scan(script, depth + 1, found);
    const k = unknownHead(argv) ? installAt(argv) : -1;
    if (k > 0) found.push(warning(binBase(argv[0]!), shown(argv.slice(k))));
  }
  const piped = pipedScript(stages);
  if (piped) found.push(piped);
}

function scan(command: string, depth: number, found: string[]): void {
  for (const pipeline of shellPipelines(command)) scanPipeline(pipeline, depth, found);
  if (depth >= MAX_DEPTH) return;
  for (const body of substitutionBodies(command)) scan(body, depth + 1, found);
}

/** One warning per install (or piped script) that follows an unknown first word. Pure. */
export function unknownWrapperWarnings(command: string): string[] {
  if (!command || command.length > 100_000) return [];
  const found: string[] = [];
  scan(command, 0, found);
  return [...new Set(found)];
}
