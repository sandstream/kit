/**
 * Whether a shell command may run its package runner somewhere other than the hook's directory.
 *
 * The npx shadow check drops `npx <name>` when `node_modules/.bin/<name>` exists in the hook's
 * cwd, because npx runs that local binary. `cd '../other' && npx <name>` runs in another
 * directory, where no local binary exists and npx fetches the registry package of that name, so
 * the check read the wrong directory and let it through untriaged (kit-research
 * claude-code-code-mode-vs-kit). When the directory can change, the shadow does not apply.
 *
 * Read without execution, conservatively: any directory change anywhere in the command counts, but one.
 * `cd <written path> && npx <name>` says where it runs, so the local binary is read there: an agent
 * writes that for a project it is not started in, and `npx prettier` was triaged as a new download.
 */
import { existsSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

const DIR_CHANGERS = new Set(["cd", "pushd", "chdir", "set-location", "sl"]);
const DIR_FLAGS = /^--(prefix|cwd|dir)(=|$)|^-C$/;

export function mayChangeDirectory(command: string): boolean {
  for (const segment of shellSegments(command)) {
    const words = shellWords(segment).map(shellWordValue);
    if (words.length > 0 && DIR_CHANGERS.has(words[0]!.toLowerCase())) return true;
    if (words.some((w) => DIR_FLAGS.test(w))) return true;
  }
  return false;
}

/** Plain `NAME=value` steps, then `cd <written path>`, then `&&`, `;` or a new line. */
const STARTS_WITH_CD =
  /^\s*((?:[A-Z][A-Z0-9_]*=[\w./:@+-]*[ \t]*(?:&&|;|\n)\s*)*)cd[ \t]+("[\w ./:@+-]+"|'[\w ./:@+-]+'|[\w./:@+-]+)[ \t]*(?:&&|;|\n)/;
/** Settings before the `cd` that change which program, or which folder, a later word means. */
const STEERS = /PATH|NODE|NPM/;

/**
 * The directory a command's runner works in: `cwd` when nothing changes it, the written path when the
 * command starts with its only `cd`, and undefined when it cannot be told. Nothing runs before that
 * `cd`, so a local binary found there means the folder exists and the `cd` works.
 */
function runnerDirectory(command: string, cwd: string): string | undefined {
  if (!mayChangeDirectory(command)) return cwd;
  const start = STARTS_WITH_CD.exec(command);
  if (!start || STEERS.test(start[1]!)) return undefined;
  if (mayChangeDirectory(command.slice(start[0].length))) return undefined;
  const path = shellWordValue(start[2]!);
  if (path.startsWith("-")) return undefined;
  // `CDPATH` sends a bare relative name to another folder.
  if (!isAbsolute(path) && !path.startsWith(".") && process.env.CDPATH) return undefined;
  return resolve(cwd, path);
}

/** Does `<cwd>/node_modules/.bin/<name>` exist? Exactly what a plain `npx <name>`
 *  resolves to before ever touching the registry. */
function hasLocalBin(cwd: string, name: string): boolean {
  if (existsSync(join(cwd, "node_modules", ".bin", name))) return true;
  return (
    process.platform === "win32" && existsSync(join(cwd, "node_modules", ".bin", `${name}.cmd`))
  );
}

/** Runner names a local `.bin` shadows, read in the directory npx runs in: none when that directory
 *  cannot be told from the command. */
export function shadowedBins(command: string, names: string[], cwd?: string): string[] {
  const directory = cwd ? runnerDirectory(command, cwd) : undefined;
  return directory ? names.filter((name) => hasLocalBin(directory, name)) : [];
}

/** True when `ref` (`npm:<name>[@version]`) names exactly `bare` — not merely a prefix
 *  (`npm:tsc-x` must not match `bare = "tsc"`). The version suffix always starts `@`,
 *  and a bare scoped name (`@scope/pkg`) never collides with that. */
export function refIsBareName(ref: string, bare: string): boolean {
  const prefix = `npm:${bare}`;
  return ref === prefix || ref.startsWith(`${prefix}@`);
}
