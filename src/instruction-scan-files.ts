import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  opendirSync,
  readSync,
  realpathSync,
  statSync,
  type Dir,
  type Dirent,
} from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { harnessPaths, pathsReadBy, readsPath } from "./utils/harness-paths.js";

/** A skill's entry point, matched by name wherever it sits. */
const SKILL_ENTRY = "SKILL.md";

/**
 * Files an agent reads as instructions wherever they sit: the root instruction files of every
 * harness in the table (src/utils/harness-paths.ts), such as Codex's `AGENTS.override.md`, which
 * takes precedence over `AGENTS.md` in the same directory, and Augment's `.augment-guidelines`,
 * which `kit agent-config` writes. A skill's `SKILL.md` too.
 */
export const INSTRUCTION_NAMES: ReadonlySet<string> = new Set([
  ...pathsReadBy("triage-instructions", { surface: "instructions", base: "project" }).map((h) =>
    h.parts.at(-1)!,
  ),
  SKILL_ENTRY,
]);

/** Folders the scan reads `.md`-like files in, at any depth: rules, commands and subagents. */
const INSTRUCTION_DIRS = pathsReadBy("triage-instructions", {
  surface: ["rules", "commands", "agents"],
  base: "project",
}).map((h) => ({ parts: h.parts.map((s) => s.toLowerCase()), suffix: h.suffix ?? ".md" }));

/**
 * The dot directories the walk enters: the first segment of every project path the scan reads,
 * and of every skills folder, since `SKILL.md` is matched by name wherever it sits.
 */
const INSTRUCTION_DOT_DIRS = new Set(
  harnessPaths({ base: "project" })
    .filter(
      (h) =>
        (h.shape === "dir" || h.parts.length > 1) &&
        (h.surface === "skills" || readsPath("triage-instructions", h)),
    )
    .map((h) => h.parts[0]!)
    .filter((first) => first.startsWith(".")),
);
/** Root names a harness reads as a file or as a folder (`.clinerules`); a folder by that name is walked. */
const FOLDER_NAMES = new Set(
  harnessPaths({ base: "project", shape: "dir" })
    .filter((h) => h.parts.length === 1)
    .map((h) => h.parts[0]!.toLowerCase()),
);
const SKIPPED_DIRS = new Set(["node_modules", "dist", "build", "vendor", "target", "coverage"]);
const MAX_DEPTH = 8;
const MAX_ENTRIES = 20_000;
const MAX_FILES = 500;
const MAX_BYTES = 1_000_000;

export interface InstructionCoverageGap {
  path: string;
  reason:
    | "directory-read"
    | "depth-limit"
    | "entry-limit"
    | "file-limit"
    | "finding-limit"
    | "dangling-link"
    | "link-cycle";
}

interface DiscoveryState {
  files: string[];
  coverageGaps: InstructionCoverageGap[];
  seen: number;
  stopped: boolean;
  match: (relPath: string) => boolean;
  /** Repo-relative `commands/` and `agents/` dirs of plugin roots, each ending in `/`. */
  pluginMdDirs: string[];
  /** Repo-relative Open Factory Spec roots (a folder holding `factory.yaml`), each ending in `/`. */
  factoryRoots: string[];
  /** Real paths of the directories on the current walk path: a link back to one is a cycle. */
  ancestors: Set<string>;
}

/** INSTRUCTION_NAMES lower-cased: macOS and Windows open `agents.md` when an agent asks for `AGENTS.md`. */
const INSTRUCTION_NAMES_LOWER = new Set([...INSTRUCTION_NAMES].map((n) => n.toLowerCase()));

/** True when `parts` (lower-cased directories) hold `dir` as a contiguous run. */
function holds(parts: string[], dir: string[]): boolean {
  for (let i = 0; i + dir.length <= parts.length; i++) {
    if (dir.every((seg, j) => parts[i + j] === seg)) return true;
  }
  return false;
}

/**
 * BMad reads `_bmad/custom/*.toml` over its own agents and workflows, and the text of the values goes
 * into the prompt (kit-research `bmad-7-3-vs-kit`).
 */
const BMAD_OVERRIDES = ["_bmad", "custom"];

export function isInstructionFile(relPath: string): boolean {
  const parts = relPath.split(/[\\/]+/);
  const name = parts.at(-1) ?? "";
  if (INSTRUCTION_NAMES_LOWER.has(name.toLowerCase())) return true;
  const dirs = parts.slice(0, -1).map((s) => s.toLowerCase());
  const lower = name.toLowerCase();
  if (lower.endsWith(".toml") && holds(dirs, BMAD_OVERRIDES)) return true;
  return INSTRUCTION_DIRS.some((d) => lower.endsWith(d.suffix) && holds(dirs, d.parts));
}

/**
 * A plugin root loads `commands/*.md` as slash commands and `agents/*.md` as subagents, without a
 * `.claude/` above them (code.claude.com/docs/en/plugins-reference). A directory is a plugin root
 * when it holds Claude Code's `.claude-plugin/plugin.json` or Codex's `.codex-plugin/plugin.json`.
 */
const PLUGIN_MD_DIRS = new Set(["commands", "agents"]);
const PLUGIN_MANIFESTS = [
  join(".claude-plugin", "plugin.json"),
  join(".codex-plugin", "plugin.json"),
];

function isPluginRoot(abs: string): boolean {
  return PLUGIN_MANIFESTS.some((manifest) => {
    try {
      return statSync(join(abs, manifest)).isFile();
    } catch {
      return false;
    }
  });
}

/** A `.md` file under a plugin root's `commands/` or `agents/`, at any depth. */
function inPluginMdDir(state: DiscoveryState, rel: string, isDir: boolean): boolean {
  if (isDir || !rel.toLowerCase().endsWith(".md")) return false;
  return state.pluginMdDirs.some((dir) => rel.startsWith(dir));
}

/**
 * Open Factory Spec prompt files (github.com/warpdotdev/open-factory-spec `SPEC.md`): a folder that
 * holds `factory.yaml` declares workers, automations, blueprint stages and scorers whose Markdown
 * bodies an agent reads as instructions. kit-research `open-factory-spec-vs-kit` measured the scan
 * reading 1 of a fixture factory's 6 prompt files and still saying `complete: true`.
 */
const FACTORY_MANIFEST = "factory.yaml";
const FACTORY_PROMPT_NAMES: ReadonlySet<string> = new Set([
  "worker.md",
  "automation.md",
  "scorer.md",
]);
const FACTORY_STAGE_DIR = "stages";

function isFactoryRoot(abs: string): boolean {
  try {
    return statSync(join(abs, FACTORY_MANIFEST)).isFile();
  } catch {
    return false;
  }
}

/** True when `rel` is a factory prompt file under one of the walk's factory roots. Pure. */
function isFactoryPromptFile(factoryRoots: readonly string[], rel: string): boolean {
  const root = factoryRoots.find((r) => r === "" || rel.startsWith(r));
  if (root === undefined) return false;
  const parts = rel.slice(root.length).split("/");
  const name = parts.at(-1)!.toLowerCase();
  if (FACTORY_PROMPT_NAMES.has(name)) return true;
  return name.endsWith(".md") && parts.at(-2)?.toLowerCase() === FACTORY_STAGE_DIR;
}

/** A plugin root's command or agent, or a factory prompt: loaded by where it sits, not its name. */
function inLoadedMdDir(state: DiscoveryState, rel: string, isDir: boolean): boolean {
  return (
    inPluginMdDir(state, rel, isDir) || (!isDir && isFactoryPromptFile(state.factoryRoots, rel))
  );
}

function relativePath(root: string, path: string): string {
  return relative(root, path).split(sep).join("/") || ".";
}

function omittedDirectory(name: string): boolean {
  return SKIPPED_DIRS.has(name) || (name.startsWith(".") && !INSTRUCTION_DOT_DIRS.has(name));
}

/**
 * What a directory entry is once a symlink is resolved, as an agent opening the path sees it.
 * `real` is the directory's real path; `dangling` is a link that resolves to nothing.
 */
function resolveEntry(
  path: string,
  realParent: string,
  entry: Dirent,
): { isDir: boolean; real: string; dangling: boolean } {
  const real = join(realParent, entry.name);
  if (!entry.isSymbolicLink()) return { isDir: entry.isDirectory(), real, dangling: false };
  try {
    if (!statSync(path).isDirectory()) return { isDir: false, real, dangling: false };
    return { isDir: true, real: realpathSync(path), dangling: false };
  } catch {
    return { isDir: false, real, dangling: true };
  }
}

/** A directory being walked: its path as reached, and its real path with links resolved. */
interface WalkDir {
  abs: string;
  real: string;
}

function visit(
  root: string,
  { abs, real: realAbs }: WalkDir,
  depth: number,
  entry: Dirent,
  state: DiscoveryState,
): void {
  const path = join(abs, entry.name);
  const rel = relativePath(root, path);
  // A folder link is entered where a folder would be: Claude Code loads a symlinked `.claude/rules/`.
  const { isDir, real, dangling } = resolveEntry(path, realAbs, entry);
  if (isDir && PLUGIN_MD_DIRS.has(entry.name) && isPluginRoot(abs)) {
    state.pluginMdDirs.push(`${rel}/`);
  }
  // `.clinerules` is a file for one Cline version and a rule folder for another: a folder is walked.
  const ruleFolder = isDir && FOLDER_NAMES.has(entry.name.toLowerCase());
  if ((!ruleFolder && state.match(rel)) || inLoadedMdDir(state, rel, isDir)) {
    if (state.files.length < MAX_FILES) state.files.push(rel);
    else {
      state.coverageGaps.push({ path: rel, reason: "file-limit" });
      state.stopped = true;
    }
  } else if (omittedDirectory(entry.name)) {
    return;
  } else if (dangling) {
    // The link may have named a folder of instructions: fail closed, as for a dangling file link.
    state.coverageGaps.push({ path: rel, reason: "dangling-link" });
  } else if (isDir) {
    if (state.ancestors.has(real)) state.coverageGaps.push({ path: rel, reason: "link-cycle" });
    else if (depth < MAX_DEPTH) walk(root, path, real, depth + 1, state);
    else state.coverageGaps.push({ path: rel, reason: "depth-limit" });
  }
}

function walk(
  root: string,
  abs: string,
  realAbs: string,
  depth: number,
  state: DiscoveryState,
): void {
  let directory: Dir | undefined;
  const path = relativePath(root, abs);
  state.ancestors.add(realAbs);
  if (isFactoryRoot(abs)) state.factoryRoots.push(path === "." ? "" : `${path}/`);
  try {
    directory = opendirSync(abs);
    while (!state.stopped) {
      const entry = directory.readSync();
      if (!entry) break;
      if (++state.seen > MAX_ENTRIES) {
        state.coverageGaps.push({ path, reason: "entry-limit" });
        state.stopped = true;
      } else visit(root, { abs, real: realAbs }, depth, entry, state);
    }
  } catch {
    state.coverageGaps.push({ path, reason: "directory-read" });
  } finally {
    state.ancestors.delete(realAbs);
    try {
      directory?.closeSync();
    } catch {
      state.coverageGaps.push({ path, reason: "directory-read" });
    }
  }
}

/**
 * Discover files and preserve every traversal failure or reached limit. `match` widens or narrows
 * which repo-relative paths count; the default is the files an agent loads as instructions.
 */
export function discoverInstructionFiles(
  root: string,
  match: (relPath: string) => boolean = isInstructionFile,
): {
  files: string[];
  coverageGaps: InstructionCoverageGap[];
} {
  const state: DiscoveryState = {
    files: [],
    coverageGaps: [],
    seen: 0,
    stopped: false,
    match,
    pluginMdDirs: [],
    factoryRoots: [],
    ancestors: new Set(),
  };
  walk(root, root, realOrSelf(root), 0, state);
  return { files: state.files.sort(), coverageGaps: state.coverageGaps };
}

function realOrSelf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

/**
 * Selected files whose real path lies outside `root`, reached through a file or folder link.
 * They are read, because the agent reads them, and named so a reader knows they are not in the repo.
 */
export function filesOutsideRoot(
  root: string,
  files: readonly string[],
): { file: string; target: string }[] {
  const realRoot = realOrSelf(root);
  const outside: { file: string; target: string }[] = [];
  for (const file of files) {
    let target: string;
    try {
      target = realpathSync(join(root, file));
    } catch {
      continue;
    }
    const rel = relative(realRoot, target);
    if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel))
      outside.push({ file, target });
  }
  return outside;
}

/** File-list convenience API. Use discoverInstructionFiles to assess coverage. */
export function findInstructionFiles(root: string): string[] {
  return discoverInstructionFiles(root).files;
}

function readBounded(fd: number): string | null {
  const buffer = Buffer.alloc(65_536);
  const chunks: Buffer[] = [];
  let total = 0;
  while (total <= MAX_BYTES) {
    const count = readSync(fd, buffer, 0, Math.min(buffer.length, MAX_BYTES + 1 - total), null);
    if (count === 0) return Buffer.concat(chunks, total).toString("utf8");
    total += count;
    if (total > MAX_BYTES) return null;
    chunks.push(Buffer.from(buffer.subarray(0, count)));
  }
  return null;
}

/** Follow file symlinks, refuse special files, and bound the actual bytes read. */
export function readInstructionFile(path: string): string | null {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch {
    return null;
  }
  let text: string | null = null;
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() && stat.size <= MAX_BYTES) text = readBounded(fd);
  } catch {
    text = null;
  } finally {
    try {
      closeSync(fd);
    } catch {
      text = null;
    }
  }
  return text;
}
