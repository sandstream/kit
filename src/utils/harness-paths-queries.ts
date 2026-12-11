/**
 * Pure query and display helpers over the canonical `HARNESS_PATHS` table.
 * Re-exported from `./harness-paths.ts`. ADR-0006: leaf module (type-only sibling import).
 */
import type { HarnessBase, HarnessPath, HarnessReader, HarnessSurface } from "./harness-paths.js";

/** The readers each surface is meant for, per base. */
const READERS: Record<HarnessSurface, { project: HarnessReader[]; user: HarnessReader[] }> = {
  instructions: { project: ["triage-instructions"], user: ["agent-audit-user"] },
  skills: {
    project: ["agent-audit", "triage-instructions", "skill-posture", "agent-sbom", "install-gate"],
    user: ["agent-audit-user", "skill-posture", "install-gate"],
  },
  rules: { project: ["agent-audit", "triage-instructions"], user: ["agent-audit-user"] },
  commands: { project: ["agent-audit", "triage-instructions"], user: ["agent-audit-user"] },
  agents: { project: ["agent-audit", "triage-instructions"], user: ["agent-audit-user"] },
  plugins: { project: ["agent-audit"], user: [] },
  mcp: { project: ["agent-audit", "agent-sbom"], user: ["agent-audit-user"] },
  hooks: { project: ["agent-audit"], user: ["agent-audit-user"] },
  permissions: { project: [], user: ["agent-audit-user"] },
};

/** The readers meant to read `path`. Pure. */
export function readersOf(path: HarnessPath): readonly HarnessReader[] {
  const r = READERS[path.surface];
  return path.base === "project" ? r.project : r.user;
}

/** True when `reader` is meant to read `path` and does. Pure. */
export function readsPath(reader: HarnessReader, path: HarnessPath): boolean {
  return readersOf(path).includes(reader) && !(path.unread ?? []).includes(reader);
}

export interface HarnessFilter {
  surface?: HarnessSurface | readonly HarnessSurface[];
  base?: HarnessBase | readonly HarnessBase[];
  shape?: "dir" | "file";
}

function matches(path: HarnessPath, filter: HarnessFilter): boolean {
  const has = <T>(want: T | readonly T[] | undefined, v: T) =>
    want === undefined || (Array.isArray(want) ? want.includes(v) : want === v);
  return (
    has(filter.surface, path.surface) &&
    has(filter.base, path.base) &&
    (filter.shape === undefined || filter.shape === path.shape)
  );
}

/** Every entry in `paths` that matches `filter`. Pure. */
export function filterHarnessPaths(
  paths: readonly HarnessPath[],
  filter: HarnessFilter = {},
): HarnessPath[] {
  return paths.filter((h) => matches(h, filter));
}

/** The entries in `paths` that `reader` reads, in table order. Pure. */
export function filterPathsReadBy(
  paths: readonly HarnessPath[],
  reader: HarnessReader,
  filter: HarnessFilter = {},
): HarnessPath[] {
  return filterHarnessPaths(paths, filter).filter((h) => readsPath(reader, h));
}

/** The entries in `paths` that `reader` is meant to read and does not yet. Pure. */
export function filterPathsUnreadBy(
  paths: readonly HarnessPath[],
  reader: HarnessReader,
  filter: HarnessFilter = {},
): HarnessPath[] {
  return filterHarnessPaths(paths, filter).filter(
    (h) => readersOf(h).includes(reader) && !readsPath(reader, h),
  );
}

/**
 * True when no reader opens what `path` holds: the install gate only gates copies into a folder.
 * Such a path is named as present-but-unread wherever it exists. Pure.
 */
export function unreadByAll(path: HarnessPath): boolean {
  const readers = readersOf(path).filter((r) => r !== "install-gate");
  return readers.length > 0 && !readers.some((r) => readsPath(r, path));
}

/** The entries in `paths` matching `filter` that no reader opens. Pure. */
export function filterUnreadPaths(
  paths: readonly HarnessPath[],
  filter: HarnessFilter = {},
): HarnessPath[] {
  return filterHarnessPaths(paths, filter).filter(unreadByAll);
}

/** `<shown> (<harness>[ <note>])`, how an unread path is named. Pure. */
export function unreadLabel(path: HarnessPath, codexShown?: string): string {
  return `${shownPath(path, codexShown)} (${path.harness}${path.note ? ` ${path.note}` : ""})`;
}

/** A path as shown: `.claude/skills`, `~/.claude/skills` or `$CODEX_HOME/skills`. Pure. */
export function shownPath(path: HarnessPath, codexShown = "~/.codex"): string {
  const rel = path.parts.join("/");
  if (path.base === "project") return rel;
  return path.base === "home" ? `~/${rel}` : `${codexShown}/${rel}`;
}

/** The repo-relative POSIX path of a project entry. Pure. */
export function projectRel(path: HarnessPath): string {
  return path.parts.join("/");
}
