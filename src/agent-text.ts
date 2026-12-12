/**
 * `kit agent-text`: the agent-facing text a repository puts in front of each harness, measured.
 *
 * kit-research `prose-ablation-prompt-vs-kit-rig` (decision sweep item 2.6): the first step of
 * pruning agent rules is an inventory with byte sizes, and kit had no command for it. This lists
 * every file a harness loads as instructions, rules, skills, commands, subagents or prompts, with
 * its bytes, the harnesses that read it, and the bytes it shares with other such files. Classifying
 * what the text claims stays above kit: no model, no judgement, only files and bytes.
 *
 * Duplicated bytes are counted by line: a line of at least `MIN_SHARED_LINE_BYTES` bytes (trailing
 * space ignored) that also appears in another file. `repeatedBytes` counts each such line once per
 * copy after the first, in path order, so it is the text a reader could drop and keep one copy of.
 * Per harness, the same count over only the files that harness reads: what it loads twice.
 *
 * Claude Code reads `AGENTS.md` itself where no `CLAUDE.md` is in effect (`withDirectAgentsMd`).
 * A harness that expands `@path` imports (Claude Code in `CLAUDE.md`, Gemini CLI in `GEMINI.md`)
 * reads the imported files too, so each one is credited to that harness, once
 * (`src/utils/instruction-imports.ts`: bounded depth, inside the project only).
 *
 * Read-only and deterministic: it reads files, bounded (`readInstructionFile`: 1 MB a file, symlinks
 * followed, special files refused), and runs nothing they name.
 */
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import {
  discoverInstructionFiles,
  readInstructionFile,
  type InstructionCoverageGap,
} from "./instruction-scan-files.js";
import { IMPORT_DEPTH, resolveImports } from "./utils/instruction-imports.js";

/** A line shorter than this (headings like `## Tests`, fences, list markers) is not counted as shared. */
const MIN_SHARED_LINE_BYTES = 20;

export type TextKind = "instructions" | "rules" | "skill" | "command" | "agent" | "prompt";

/**
 * Which harness reads which agent-facing file, by repo-relative path split on `/`.
 *
 * This table moves to the shared harness → paths table in `src/utils/` (decision sweep item 2.1)
 * once that lands; until then it is the one place `kit agent-text` keeps it.
 *
 * Sources: each harness's documentation of its rules files, and the paths kit's own writers and
 * readers use (`AGENT_TARGETS`, `PROJECT_SKILL_DIRS`, `agent-unread-surfaces.ts`). Only `SKILL.md`
 * counts for a skill: the files beside it load when the skill asks for them.
 */
const AGENTS_MD_READERS = [
  "Codex",
  "OpenCode",
  "Cursor",
  "GitHub Copilot",
  "Factory Droid",
  "Kiro",
  "Kilo Code",
];

interface Surface {
  kind: TextKind;
  harnesses: string[];
  matches: (parts: string[]) => boolean;
}

const name = (parts: string[]) => parts[parts.length - 1] ?? "";
/**
 * macOS and Windows open `agents.md` when an agent asks for `AGENTS.md` (case-insensitive file
 * systems by default), so a file name is compared without case there and exactly on Linux.
 */
const FOLD_CASE = process.platform === "darwin" || process.platform === "win32";
function named(parts: string[], file: string): boolean {
  const last = name(parts);
  return FOLD_CASE ? last.toLowerCase() === file.toLowerCase() : last === file;
}
const atRoot = (parts: string[], file: string) => parts.length === 1 && parts[0] === file;
/** `parts` sits anywhere below `<dir>/<sub>/` (a `.claude/rules/…` file at any depth). */
function under(parts: string[], dir: string, sub?: string): boolean {
  for (let i = 0; i < parts.length - 1; i++) {
    if (parts[i] !== dir) continue;
    if (sub === undefined) return true;
    if (parts[i + 1] === sub && i + 2 < parts.length) return true;
  }
  return false;
}
const skillOf = (dir: string) => (parts: string[]) =>
  named(parts, "SKILL.md") && under(parts, dir, "skills");

const HARNESS_TEXT: readonly Surface[] = [
  { kind: "instructions", harnesses: ["Claude Code"], matches: (p) => named(p, "CLAUDE.md") },
  {
    kind: "instructions",
    harnesses: ["Claude Code"],
    matches: (p) => named(p, "CLAUDE.local.md"),
  },
  { kind: "instructions", harnesses: AGENTS_MD_READERS, matches: (p) => named(p, "AGENTS.md") },
  { kind: "instructions", harnesses: ["Codex"], matches: (p) => named(p, "AGENTS.override.md") },
  { kind: "instructions", harnesses: ["Gemini CLI"], matches: (p) => named(p, "GEMINI.md") },
  { kind: "instructions", harnesses: ["Cursor"], matches: (p) => atRoot(p, ".cursorrules") },
  { kind: "instructions", harnesses: ["Windsurf"], matches: (p) => atRoot(p, ".windsurfrules") },
  {
    kind: "instructions",
    harnesses: ["Augment"],
    matches: (p) => atRoot(p, ".augment-guidelines"),
  },
  { kind: "instructions", harnesses: ["Cline"], matches: (p) => atRoot(p, ".clinerules") },
  {
    kind: "instructions",
    harnesses: ["GitHub Copilot"],
    matches: (p) => p.join("/") === ".github/copilot-instructions.md",
  },
  {
    kind: "rules",
    harnesses: ["GitHub Copilot"],
    matches: (p) => under(p, ".github", "instructions") && name(p).endsWith(".instructions.md"),
  },
  {
    kind: "prompt",
    harnesses: ["GitHub Copilot"],
    matches: (p) => under(p, ".github", "prompts") && name(p).endsWith(".prompt.md"),
  },
  {
    kind: "agent",
    harnesses: ["GitHub Copilot"],
    matches: (p) => under(p, ".github", "agents") && name(p).endsWith(".agent.md"),
  },
  {
    kind: "rules",
    harnesses: ["Cursor"],
    matches: (p) => under(p, ".cursor", "rules") && /\.mdc?$/.test(name(p)),
  },
  {
    kind: "rules",
    harnesses: ["Claude Code"],
    matches: (p) => under(p, ".claude", "rules") && name(p).endsWith(".md"),
  },
  {
    kind: "command",
    harnesses: ["Claude Code"],
    matches: (p) => under(p, ".claude", "commands") && name(p).endsWith(".md"),
  },
  {
    kind: "agent",
    harnesses: ["Claude Code"],
    matches: (p) => under(p, ".claude", "agents") && name(p).endsWith(".md"),
  },
  {
    kind: "command",
    harnesses: ["Gemini CLI"],
    matches: (p) => under(p, ".gemini", "commands") && name(p).endsWith(".toml"),
  },
  { kind: "skill", harnesses: ["Claude Code"], matches: skillOf(".claude") },
  { kind: "skill", harnesses: ["Codex"], matches: skillOf(".agents") },
  { kind: "skill", harnesses: ["Codex"], matches: skillOf(".codex") },
  { kind: "skill", harnesses: ["Cursor"], matches: skillOf(".cursor") },
  { kind: "skill", harnesses: ["Gemini CLI"], matches: skillOf(".gemini") },
  { kind: "skill", harnesses: ["GitHub Copilot"], matches: skillOf(".github") },
  { kind: "skill", harnesses: ["OpenCode"], matches: skillOf(".opencode") },
  {
    kind: "rules",
    harnesses: ["Cline"],
    matches: (p) => p[0] === ".clinerules" && p[1] !== "hooks" && name(p).endsWith(".md"),
  },
  {
    kind: "rules",
    harnesses: ["Windsurf"],
    matches: (p) => p[0] === ".windsurf" && p[1] === "rules" && name(p).endsWith(".md"),
  },
  {
    kind: "rules",
    harnesses: ["Roo Code"],
    matches: (p) => p[0] === ".roo" && /^rules(-|$)/.test(p[1] ?? "") && p.length > 2,
  },
  {
    kind: "rules",
    harnesses: ["Kiro"],
    matches: (p) => p[0] === ".kiro" && p[1] === "steering" && name(p).endsWith(".md"),
  },
  {
    kind: "rules",
    harnesses: ["Augment"],
    matches: (p) => p[0] === ".augment" && p[1] === "rules" && name(p).endsWith(".md"),
  },
  {
    kind: "agent",
    harnesses: ["OpenCode"],
    matches: (p) => p[0] === ".opencode" && /^agents?$/.test(p[1] ?? "") && name(p).endsWith(".md"),
  },
  {
    kind: "command",
    harnesses: ["OpenCode"],
    matches: (p) =>
      p[0] === ".opencode" && /^commands?$/.test(p[1] ?? "") && name(p).endsWith(".md"),
  },
];

/** Root dot folders the instruction walk does not enter, walked here on their own. */
const EXTRA_ROOT_DIRS = [".clinerules", ".windsurf", ".roo", ".kiro", ".augment", ".opencode"];

/** Every harness the table names, plus Aider (`CONVENTIONS.md`, read only when its config says so). */
function coveredHarnesses(): string[] {
  const all = new Set(HARNESS_TEXT.flatMap((s) => s.harnesses));
  all.add("Aider");
  return [...all].sort((a, b) => a.localeCompare(b));
}

export interface AgentTextFile {
  path: string;
  kind: TextKind;
  bytes: number;
  harnesses: string[];
  /** Bytes of this file's lines that also appear in another listed file. */
  sharedBytes: number;
  /** The other files this one shares lines with, and how many of this file's bytes. */
  sharesWith: { path: string; bytes: number }[];
  symlink?: true;
  /** Why the text was not read (too large, unreadable); bytes then come from the file size. */
  unread?: string;
}

export interface AgentTextHarness {
  harness: string;
  files: number;
  bytes: number;
  /** Bytes this harness loads more than once across the files it reads. */
  repeatedBytes: number;
}

export interface AgentTextReport {
  files: AgentTextFile[];
  harnesses: AgentTextHarness[];
  totals: { files: number; bytes: number; repeatedBytes: number };
  /** Groups of files with byte-identical content. */
  identical: string[][];
  coveredHarnesses: string[];
  minSharedLineBytes: number;
  coverageGaps: InstructionCoverageGap[];
}

function classify(rel: string): Surface[] {
  const parts = rel.split("/");
  return HARNESS_TEXT.filter((s) => s.matches(parts));
}

/** A directory, not a symlink to one: the walk stays inside the repository. */
function isRealDirectory(path: string): boolean {
  try {
    return lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** Aider reads `CONVENTIONS.md` only when `.aider.conf.yml` names it under `read:`. */
function aiderReadsConventions(root: string): boolean {
  try {
    return /CONVENTIONS\.md/.test(readFileSync(join(root, ".aider.conf.yml"), "utf-8"));
  } catch {
    return false;
  }
}

/** Repo-relative, `/`-separated paths of every candidate file. */
function discover(root: string): { paths: string[]; gaps: InstructionCoverageGap[] } {
  const match = (rel: string) => classify(rel).length > 0;
  const main = discoverInstructionFiles(root, match);
  const paths = new Set(main.files);
  const gaps = [...main.coverageGaps];
  for (const dir of EXTRA_ROOT_DIRS) {
    const abs = join(root, dir);
    if (isFile(abs)) {
      if (match(dir)) paths.add(dir);
      continue;
    }
    if (!isRealDirectory(abs)) continue;
    const sub = discoverInstructionFiles(abs, (rel) => match(`${dir}/${rel}`));
    for (const rel of sub.files) paths.add(`${dir}/${rel}`);
    gaps.push(...sub.coverageGaps.map((g) => ({ ...g, path: `${dir}/${g.path}` })));
  }
  if (aiderReadsConventions(root) && isFile(join(root, "CONVENTIONS.md")))
    paths.add("CONVENTIONS.md");
  return { paths: [...paths].sort(), gaps };
}

function sizeOf(path: string): number {
  try {
    return statSync(path).size;
  } catch {
    return 0;
  }
}

function isSymlink(path: string): boolean {
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
}

interface Read {
  path: string;
  kind: TextKind;
  harnesses: string[];
  text: string | null;
  bytes: number;
  symlink: boolean;
}

function readOne(root: string, rel: string): Read | null {
  const abs = join(root, ...rel.split("/"));
  const surfaces =
    rel === "CONVENTIONS.md"
      ? [{ kind: "instructions" as const, harnesses: ["Aider"] }]
      : classify(rel);
  if (surfaces.length === 0 || !isFile(abs)) return null;
  const text = readInstructionFile(abs);
  const harnesses = [...new Set(surfaces.flatMap((s) => s.harnesses))];
  const bytes = text === null ? sizeOf(abs) : Buffer.byteLength(text, "utf8");
  return { path: rel, kind: surfaces[0].kind, harnesses, text, bytes, symlink: isSymlink(abs) };
}

/** The lines of `text` that can count as shared, with their bytes (newline included). */
function countedLines(text: string): { key: string; bytes: number }[] {
  return text
    .split("\n")
    .map((line) => line.replace(/\s+$/, ""))
    .filter((key) => Buffer.byteLength(key, "utf8") >= MIN_SHARED_LINE_BYTES)
    .map((key) => ({ key, bytes: Buffer.byteLength(key, "utf8") + 1 }));
}

/** Bytes repeated across `files` after each line's first copy, in the order given. */
function repeatedBytes(files: Read[]): number {
  const seen = new Set<string>();
  let repeated = 0;
  for (const f of files) {
    if (f.text === null) continue;
    const lines = countedLines(f.text);
    for (const { key, bytes } of lines) if (seen.has(key)) repeated += bytes;
    for (const { key } of lines) seen.add(key);
  }
  return repeated;
}

function shared(reads: Read[]): Pick<AgentTextFile, "sharedBytes" | "sharesWith">[] {
  const owners = new Map<string, Set<number>>();
  reads.forEach((r, i) => {
    if (r.text === null) return;
    for (const { key } of countedLines(r.text)) {
      const set = owners.get(key) ?? new Set<number>();
      set.add(i);
      owners.set(key, set);
    }
  });
  return reads.map((r, i) => {
    if (r.text === null) return { sharedBytes: 0, sharesWith: [] };
    let sharedBytes = 0;
    const withOther = new Map<number, number>();
    for (const { key, bytes } of countedLines(r.text)) {
      const others = [...(owners.get(key) ?? [])].filter((j) => j !== i);
      if (others.length === 0) continue;
      sharedBytes += bytes;
      for (const j of others) withOther.set(j, (withOther.get(j) ?? 0) + bytes);
    }
    const sharesWith = [...withOther]
      .map(([j, bytes]) => ({ path: reads[j].path, bytes }))
      .sort((a, b) => b.bytes - a.bytes || a.path.localeCompare(b.path));
    return { sharedBytes, sharesWith };
  });
}

function identicalGroups(reads: Read[]): string[][] {
  const byHash = new Map<string, string[]>();
  for (const r of reads) {
    if (r.text === null || r.bytes === 0) continue;
    const hash = createHash("sha256").update(r.text).digest("hex");
    byHash.set(hash, [...(byHash.get(hash) ?? []), r.path]);
  }
  return [...byHash.values()].filter((g) => g.length > 1);
}

function byHarness(reads: Read[]): AgentTextHarness[] {
  const names = [...new Set(reads.flatMap((r) => r.harnesses))].sort((a, b) => a.localeCompare(b));
  return names.map((harness) => {
    const mine = reads.filter((r) => r.harnesses.includes(harness));
    return {
      harness,
      files: mine.length,
      bytes: mine.reduce((sum, r) => sum + r.bytes, 0),
      repeatedBytes: repeatedBytes(mine),
    };
  });
}

/**
 * Claude Code (v2.1.277+) reads an `AGENTS.md` or `.claude/AGENTS.md` directly when no `CLAUDE.md`,
 * `.claude/CLAUDE.md` or `CLAUDE.local.md` sits in that directory or one above it, up to the project
 * root, and expands its `@path` imports (code.claude.com/docs/en/memory, "When Claude Code reads
 * AGENTS.md"; the default `claude-md-or-agents-md`). User and managed `CLAUDE.md` files do not count,
 * and a session can turn the built-in reader off; kit sees neither, so it credits the default.
 */
const CLAUDE_MD_FILES = [["CLAUDE.md"], [".claude", "CLAUDE.md"], ["CLAUDE.local.md"]];

function claudeReadsAgentsMd(root: string, rel: string): boolean {
  const parts = rel.split("/");
  if (!named(parts, "AGENTS.md")) return false;
  const dir = parts.slice(0, parts.at(-2) === ".claude" ? -2 : -1);
  for (let i = dir.length; i >= 0; i--) {
    const at = dir.slice(0, i);
    if (CLAUDE_MD_FILES.some((file) => isFile(join(root, ...at, ...file)))) return false;
  }
  return true;
}

function withDirectAgentsMd(root: string, reads: Read[]): Read[] {
  for (const r of reads) {
    if (!r.harnesses.includes("Claude Code") && claudeReadsAgentsMd(root, r.path))
      r.harnesses = [...r.harnesses, "Claude Code"];
  }
  return reads;
}

/**
 * Credit each file an instruction file imports to the harnesses that expand its imports: a file
 * already listed gains the harness, any other file is listed for that harness alone.
 */
function withImports(root: string, reads: Read[]): Read[] {
  const byPath = new Map(reads.map((r) => [r.path, r]));
  for (const [rel, harnesses] of importCredits(root, reads)) {
    const known = byPath.get(rel);
    if (known) known.harnesses = [...new Set([...known.harnesses, ...harnesses])];
    else byPath.set(rel, importedRead(root, rel, harnesses));
  }
  return [...byPath.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** Each file the instruction files in `reads` import, with the harnesses that expand those imports. */
function importCredits(root: string, reads: Read[]): Map<string, Set<string>> {
  const credit = new Map<string, Set<string>>();
  for (const r of reads) {
    if (r.kind !== "instructions") continue;
    for (const harness of r.harnesses) {
      const depth = IMPORT_DEPTH[harness];
      if (depth === undefined) continue;
      for (const rel of resolveImports(root, r.path, depth, readInstructionFile)) {
        const set = credit.get(rel) ?? new Set<string>();
        set.add(harness);
        credit.set(rel, set);
      }
    }
  }
  return credit;
}

/** A file listed only because an instruction file imports it. */
function importedRead(root: string, rel: string, harnesses: Set<string>): Read {
  const abs = join(root, ...rel.split("/"));
  const text = readInstructionFile(abs);
  const bytes = text === null ? sizeOf(abs) : Buffer.byteLength(text, "utf8");
  return {
    path: rel,
    kind: "instructions",
    harnesses: [...harnesses],
    text,
    bytes,
    symlink: isSymlink(abs),
  };
}

/** The inventory of `root`. */
export function agentText(root: string): AgentTextReport {
  const { paths, gaps } = discover(root);
  const reads = withImports(
    root,
    withDirectAgentsMd(
      root,
      paths.map((rel) => readOne(root, rel)).filter((r): r is Read => r !== null),
    ),
  );
  const sharing = shared(reads);
  const files: AgentTextFile[] = reads.map((r, i) => ({
    path: r.path,
    kind: r.kind,
    bytes: r.bytes,
    harnesses: r.harnesses,
    ...sharing[i],
    ...(r.symlink ? { symlink: true as const } : {}),
    ...(r.text === null ? { unread: "over 1 MB, unreadable or not a regular file" } : {}),
  }));
  return {
    files,
    harnesses: byHarness(reads),
    totals: {
      files: files.length,
      bytes: files.reduce((sum, f) => sum + f.bytes, 0),
      repeatedBytes: repeatedBytes(reads),
    },
    identical: identicalGroups(reads),
    coveredHarnesses: coveredHarnesses(),
    minSharedLineBytes: MIN_SHARED_LINE_BYTES,
    coverageGaps: gaps,
  };
}
