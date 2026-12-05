/**
 * Nested projects with their own `.claude/` directory, for `kit agent-audit`.
 *
 * Claude Code loads `<subdir>/.claude/skills` when a session starts in or below that folder, or once
 * it works on a file there (code.claude.com/docs/en/skills, "Nested", read 2026-12-05), and a session
 * started in the folder reads its `.claude/settings.json`. A monorepo of apps each with its own
 * `.claude/` got no row for any of them: `agent-audit` read the root only (kit-research
 * `anthropics-claude-quickstarts-vs-kit`; decision-sweep-2026-12-04 Wave 2, item 2.2).
 *
 * The walk is bounded (depth, entries, results), never follows a symlinked folder, and skips
 * dependency and build output and every other dot folder. Read-only.
 */
import { opendirSync, statSync, type Dir } from "node:fs";
import { join } from "node:path";
import { pathsReadBy, projectRel, type HarnessPath } from "./utils/harness-paths.js";

const SKIPPED = new Set(["node_modules", "dist", "build", "vendor", "target", "coverage"]);
const MAX_DEPTH = 6;
const MAX_ENTRIES = 20_000;
const MAX_PROJECTS = 50;

function hasClaudeDir(abs: string): boolean {
  try {
    return statSync(join(abs, ".claude")).isDirectory();
  } catch {
    return false;
  }
}

interface Walk {
  seen: number;
  out: string[];
}

function walk(abs: string, rel: string[], depth: number, state: Walk): void {
  if (depth > MAX_DEPTH) return;
  let dir: Dir | undefined;
  try {
    dir = opendirSync(abs);
    for (let e = dir.readSync(); e; e = dir.readSync()) {
      if (++state.seen > MAX_ENTRIES || state.out.length >= MAX_PROJECTS) return;
      if (!e.isDirectory() || e.name.startsWith(".") || SKIPPED.has(e.name)) continue;
      const child = join(abs, e.name);
      const childRel = [...rel, e.name];
      if (hasClaudeDir(child)) state.out.push(childRel.join("/"));
      walk(child, childRel, depth + 1, state);
    }
  } catch {
    // An unreadable folder adds nothing; the root audit still runs.
  } finally {
    try {
      dir?.closeSync();
    } catch {
      // already closed
    }
  }
}

/** Repo-relative POSIX paths of the folders below `root` that hold a `.claude/` directory, sorted. */
export function nestedClaudeProjects(root: string): string[] {
  const state: Walk = { seen: 0, out: [] };
  walk(root, [], 1, state);
  return state.out.sort();
}

const inClaude = (h: HarnessPath) => h.parts[0] === ".claude";
/** The `.claude/` folders and configs `agent-audit` reads at the root, read in each nested project too. */
const CLAUDE_DIRS = pathsReadBy("agent-audit", { base: "project", shape: "dir" }).filter(inClaude);
const CLAUDE_FILES = pathsReadBy("agent-audit", { base: "project", shape: "file" })
  .filter(inClaude)
  .map(projectRel);

/** Each nested project's `.claude/` folders, as repo-relative POSIX paths with their labels. */
export function nestedAgentDirs(nested: string[]): { dir: string; label: string }[] {
  return nested.flatMap((sub) =>
    CLAUDE_DIRS.map((h) => ({ dir: `${sub}/${projectRel(h)}`, label: h.label ?? h.surface })),
  );
}

/** Each nested project's `.claude/settings*.json`: where its scripts resolve, and how it is shown. */
export function nestedConfigs(
  root: string,
  nested: string[],
): { root: string; prefix: string; files: string[] }[] {
  return nested.map((sub) => ({
    root: join(root, ...sub.split("/")),
    prefix: `${sub}/`,
    files: CLAUDE_FILES,
  }));
}
