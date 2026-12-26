/**
 * An agent may not remove the folder that holds kit's gate hooks. `rm .claude/settings.json` was
 * refused and `rm -rf .claude` was not, although it takes the same file with it. Clearing out the
 * folder is a step people are told to take when a new model arrives ("delete your CLAUDE.md, your
 * skills and your hooks"; kit-research `model-upgrade-audits-vs-kit`).
 *
 * Read as text, segment by segment: `rm`, `mv` (of the folder, not into it), `git rm`, `git mv`,
 * `find <folder> … -delete` with no name filter, and the Windows commands. The path is resolved
 * against the working directory and a plain `cd` before it, so a `.claude` in a scratch folder is not
 * kit's. A path or a `cd` through a variable other than the home and project folders is not resolved,
 * and passes.
 */
import { basename, dirname, resolve } from "node:path";
import { withoutBlockWords } from "./install-gate-block-words.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import { shellSplit } from "./utils/shellSplit.js";

const REMOVERS = new Set(["rm", "del", "erase", "rd", "rmdir", "remove-item", "shred"]);
const MOVERS = new Set(["mv", "move", "ren", "move-item", "rename-item"]);
const FIND_FILTERS =
  /^-(?:i?name|i?path|i?regex|i?wholename|newer.*|[acm]time|[acm]min|size|empty)$/;

interface Place {
  cwd: string;
  home: string;
}

/** `word` as an absolute path, or null when a variable in it cannot be known. */
function located(word: string, at: string | null, home: string): string | null {
  const known = word
    .replace(/^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)(?=$|[\\/])/, () => home)
    .replace(/^(?:\$PWD|\$\{PWD\}|\$\{?CLAUDE_PROJECT_DIR\}?)(?=$|[\\/])/, () => at ?? "$");
  if (/[$`%]/.test(known)) return null;
  return at === null ? null : resolve(at, known);
}

/** A `*` and `?` pattern for one file name. */
function matches(pattern: string, name: string): boolean {
  const source = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replaceAll("*", ".*")
    .replaceAll("?", ".");
  return new RegExp(`^${source}$`, "i").test(name);
}

/** Whether removing `path` takes `file` with it: the file's folder, or a glob that names the file. */
function takes(path: string, file: string): boolean {
  const same = (a: string, b: string) =>
    process.platform === "linux" ? a === b : a.toLowerCase() === b.toLowerCase();
  if (same(path, dirname(file))) return true;
  if (!/[*?]/.test(basename(path))) return false;
  return same(dirname(path), dirname(file)) && matches(basename(path), basename(file));
}

/**
 * The words of a command without the variables set before it and the wrappers that run it (`sudo`,
 * `timeout 5`, `nice -n 5`, …), or null when the quoting cannot be read.
 */
export function unwrappedWords(segment: string): string[] | null {
  try {
    const all = shellSplit(withoutBlockWords(segment));
    const start = all.findIndex((w) => !/^[A-Za-z_]\w*=/.test(w));
    return start < 0 ? [] : [...unwrapCommandWrappers(all.slice(start)).argv];
  } catch {
    return null;
  }
}

const words = (segment: string): string[] => unwrappedWords(segment) ?? [];

const operands = (args: readonly string[]): string[] => args.filter((a) => !a.startsWith("-"));

/** The paths a command removes or moves away. */
function removedPaths(segment: string): string[] {
  const [first = "", ...args] = words(segment);
  const name = basename(first)
    .toLowerCase()
    .replace(/\.exe$/, "");
  if (name === "git" && args[0] === "rm") return operands(args.slice(1));
  if (name === "git" && args[0] === "mv") return operands(args.slice(1)).slice(0, -1);
  if (REMOVERS.has(name)) return operands(args);
  if (MOVERS.has(name)) return operands(args).slice(0, -1);
  if (name !== "find" || args.some((a) => FIND_FILTERS.test(a))) return [];
  const removes = args.includes("-delete") || /-exec(?:dir)?\s+\S*rm\b/.test(args.join(" "));
  return removes
    ? args.slice(
        0,
        args.findIndex((a) => a.startsWith("-")),
      )
    : [];
}

/** The folder a plain `cd` moves to; the same folder for any other command. */
function folderAfter(segment: string, at: string | null, home: string): string | null {
  const [first, ...args] = words(segment);
  if (first !== "cd" && first !== "pushd") return at;
  return located(operands(args)[0] ?? "~", at, home);
}

/** The first of `files` that a segment removes with its folder or through a glob, or null. */
export function removedWithFolder(
  segments: readonly string[],
  files: readonly string[],
  { cwd, home }: Place,
): string | null {
  let at: string | null = cwd;
  for (const segment of segments) {
    for (const word of removedPaths(segment)) {
      const path = located(word, at, home);
      const hit = path === null ? undefined : files.find((file) => takes(path, file));
      if (hit) return hit;
    }
    at = folderAfter(segment, at, home);
  }
  return null;
}
