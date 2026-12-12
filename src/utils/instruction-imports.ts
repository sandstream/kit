/**
 * `@path` imports in agent instruction files, resolved inside one project.
 *
 * Claude Code expands `@path/to/file` in `CLAUDE.md` (and in an `AGENTS.md` it reads): relative paths
 * resolve against the importing file, imports recurse up to four hops, and code spans and fenced
 * code blocks are skipped (code.claude.com/docs/en/memory, "Import additional files", read
 * 2026-12-10). Gemini CLI does the same in `GEMINI.md` with a default depth of five
 * (gemini-cli docs/reference/memport.md, read 2026-12-10). Codex and the other `AGENTS.md` readers
 * read the file as text and expand nothing.
 *
 * kit-research `mitos-vs-kit`: a `CLAUDE.md` that is only `@AGENTS.md` made `kit agent-config` write
 * its block into both files, so Claude Code loaded it twice, and `kit agent-text` counted 145 B for
 * Claude Code where it loads 174 B. Both now ask this module which files a harness really loads.
 *
 * Bounded and read-only: the caller supplies the reader (with its own size cap), only files whose
 * real path stays inside the project are followed (a `~/` or outside import is not), each file is
 * visited once, and the depth is capped.
 */
import { realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

/** Import depth per harness that expands `@path` imports; a harness not named here expands none. */
export const IMPORT_DEPTH: Readonly<Record<string, number>> = {
  "Claude Code": 4,
  "Gemini CLI": 5,
};

/** The text with fenced code blocks and inline code spans blanked, so no import is read there. */
function withoutCode(text: string): string {
  const out: string[] = [];
  let fence: string | null = null;
  for (const line of text.split("\n")) {
    const open = /^ {0,3}(`{3,}|~{3,})/.exec(line);
    if (fence !== null) {
      if (open && open[1][0] === fence[0] && open[1].length >= fence.length) fence = null;
      out.push("");
      continue;
    }
    if (open) {
      fence = open[1];
      out.push("");
      continue;
    }
    out.push(line.replace(/(`+)[\s\S]*?\1/g, " "));
  }
  return out.join("\n");
}

/**
 * The import paths `text` names, in order: an `@` at the start of a line or after whitespace,
 * up to the first unescaped space (`\ ` keeps a space). A quoted path is not an import.
 */
export function importPaths(text: string): string[] {
  const found: string[] = [];
  for (const m of withoutCode(text).matchAll(/(?:^|\s)@((?:\\ |[^\s])+)/g)) {
    const raw = m[1].replace(/\\ /g, " ");
    if (/^["']/.test(raw)) continue;
    found.push(raw);
  }
  return found;
}

function realOrNull(path: string): string | null {
  try {
    return realpathSync(path);
  } catch {
    return null;
  }
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** `abs` as a `/`-separated path relative to `realRoot`, or null when it lies outside it. */
function insideRel(realRoot: string, abs: string): string | null {
  const rel = relative(realRoot, abs);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) return null;
  return rel.split(sep).join("/");
}

/**
 * Every file `startRel` imports, directly or through other imports, within `maxDepth` hops, as
 * project-relative `/` paths, each once and never `startRel` itself. `read` returns a file's text
 * or null (too large, unreadable). An import outside `root`, through a symlink included, is not
 * followed; neither is a `~/` path.
 */
export function resolveImports(
  root: string,
  startRel: string,
  maxDepth: number,
  read: (abs: string) => string | null,
): string[] {
  const realRoot = realOrNull(root);
  const start = realOrNull(join(root, ...startRel.split("/")));
  if (realRoot === null || start === null) return [];
  const seen = new Set<string>([start]);
  const out: string[] = [];
  let frontier = [start];
  for (let depth = 0; depth < maxDepth && frontier.length > 0; depth++) {
    const next: string[] = [];
    for (const file of frontier) {
      const text = read(file);
      if (text === null) continue;
      for (const [target, rel] of newImports(realRoot, file, text, seen)) {
        out.push(rel);
        next.push(target);
      }
    }
    frontier = next;
  }
  return out;
}

/**
 * The imports in `text` (read from `file`) not in `seen` that stay inside `realRoot`, as
 * `[real path, project-relative path]` pairs; each one is added to `seen`.
 */
function newImports(
  realRoot: string,
  file: string,
  text: string,
  seen: Set<string>,
): Array<[string, string]> {
  const found: Array<[string, string]> = [];
  for (const path of importPaths(text)) {
    if (path.startsWith("~")) continue;
    const target = realOrNull(resolve(dirname(file), path));
    if (target === null || seen.has(target) || !isFile(target)) continue;
    const rel = insideRel(realRoot, target);
    if (rel === null) continue;
    seen.add(target);
    found.push([target, rel]);
  }
  return found;
}
