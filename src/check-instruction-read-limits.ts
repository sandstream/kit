/**
 * `kit check` row `instruction text past harness read limits`: instruction text a harness does not
 * read because it is past a limit the harness documents. Arithmetic over file sizes and one table
 * of vendor limits. No model (ADR-0001). From kit-research harness-reading-list-vs-kit.
 *
 * Codex builds one chain of `AGENTS.md` files from the project root down to the working directory
 * and stops adding files once the chain reaches `project_doc_max_bytes`. The file nearest the work
 * comes last, so it is the one that is lost. The row checks the chain that ends in every directory
 * with a Codex instruction file, and names each file Codex reads only in part or not at all.
 *
 * Not modelled, and named in the row: harnesses without a documented limit that kit has read, the
 * global `~/.codex/AGENTS.md` (the docs do not say whether it counts toward the chain), the blank
 * lines Codex joins files with, `~/.codex/config.toml`, Claude Code's `@path` imports, its larger
 * limits with a 1M context window, and auto memory `MEMORY.md`, which lives under
 * `~/.claude/projects/`, not in the repository.
 */
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { SecurityCheckResult } from "./check-security.js";
import { discoverInstructionFiles, readInstructionFile } from "./instruction-scan-files.js";

/** One documented read limit. Add a row only from vendor docs actually read, with the source. */
interface ReadLimit {
  harness: string;
  /** What the limit applies to, as the vendor docs describe it. */
  applies: string;
  unit: "bytes" | "characters";
  max: number;
  /** `chain`: the sum over the files loaded together. `file`: each file on its own. */
  measure: "chain" | "file";
  /** What the harness does past the limit. */
  past: "stops adding files" | "reads only the start" | "skips the file";
  source: string;
}

/**
 * The documented limits.
 *
 * - Codex, learn.chatgpt.com/docs/agent-configuration/agents-md (read 2026-12-07): "Codex skips
 *   empty files and stops adding files once the combined size reaches the limit defined by
 *   `project_doc_max_bytes` (32 KiB by default)." In each directory it "checks for
 *   `AGENTS.override.md`, then `AGENTS.md`, then any fallback names in
 *   `project_doc_fallback_filenames`", and "includes at most one file per directory".
 *   learn.chatgpt.com/docs/config-file/config-reference (read 2026-12-07): `project_doc_max_bytes`
 *   is "Maximum bytes read from `AGENTS.md` when building project instructions", and "You can also
 *   add project-scoped overrides in `.codex/config.toml` files", loaded "only when you trust the
 *   project".
 * - Claude Code, code.claude.com/docs/en/memory (read 2026-12-07): "When a subdirectory `CLAUDE.md`
 *   or a rules file that loads on demand is over a per-file size limit, Claude receives only the
 *   start of it." The limit is "200K context window: 40,000 characters" (larger with 1M). It
 *   applies to `CLAUDE.md` and `CLAUDE.local.md` in a subdirectory, rules files in a
 *   subdirectory's `.claude/rules/`, and path-scoped rules in the project's `.claude/rules/`.
 *   Also: "Claude Code skips a CLAUDE.md file over 4 MiB."
 */
const READ_LIMITS: readonly ReadLimit[] = [
  {
    harness: "Codex",
    applies: "AGENTS.md chain, project root down to the working directory",
    unit: "bytes",
    max: 32_768,
    measure: "chain",
    past: "stops adding files",
    source: "learn.chatgpt.com/docs/agent-configuration/agents-md",
  },
  {
    harness: "Claude Code",
    applies: "subdirectory CLAUDE.md or CLAUDE.local.md, and rules files that load on demand",
    unit: "characters",
    max: 40_000,
    measure: "file",
    past: "reads only the start",
    source: "code.claude.com/docs/en/memory",
  },
  {
    harness: "Claude Code",
    applies: "any CLAUDE.md or CLAUDE.local.md",
    unit: "bytes",
    max: 4 * 1024 * 1024,
    measure: "file",
    past: "skips the file",
    source: "code.claude.com/docs/en/memory",
  },
];

/** Harnesses kit lists that read instruction text, with no limit in `READ_LIMITS`. */
const NOT_COVERED =
  "Cursor, GitHub Copilot, Gemini CLI, Windsurf, OpenCode, Cline, Augment, Roo Code, Kiro, Factory Droid, Kilo Code, Aider";
const NAME = "instruction text past harness read limits";
const BASE = { category: "governance", name: NAME } as const;
const SHOWN = 10;
const CODEX_CONFIG = ".codex/config.toml";

const n = (v: number): string => v.toLocaleString("en-US");
const plural = (v: number, noun: string): string => `${n(v)} ${noun}${v === 1 ? "" : "s"}`;

const [CODEX, CLAUDE_ON_DEMAND, CLAUDE_SKIP] = READ_LIMITS as [ReadLimit, ReadLimit, ReadLimit];

interface CodexConfig {
  max: number;
  fallbacks: string[];
  /** Where the limit came from, for the row text. */
  origin: string;
}

/** `project_doc_max_bytes` and `project_doc_fallback_filenames` from the repo's `.codex/config.toml`. */
function codexConfig(root: string): CodexConfig {
  const fallback = `Codex default; no project_doc_max_bytes in ${CODEX_CONFIG}, ~/.codex/config.toml not read`;
  let raw: string;
  try {
    raw = readFileSync(join(root, ".codex", "config.toml"), "utf8");
  } catch {
    return { max: CODEX.max, fallbacks: [], origin: fallback };
  }
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(raw) as Record<string, unknown>;
  } catch {
    return {
      max: CODEX.max,
      fallbacks: [],
      origin: `Codex default; ${CODEX_CONFIG} could not be parsed`,
    };
  }
  const names = doc["project_doc_fallback_filenames"];
  const fallbacks = Array.isArray(names)
    ? names.filter((s): s is string => typeof s === "string" && /^[^/\\]+$/.test(s))
    : [];
  const max = doc["project_doc_max_bytes"];
  if (typeof max === "number" && Number.isInteger(max) && max > 0) {
    return {
      max,
      fallbacks,
      origin: `project_doc_max_bytes in ${CODEX_CONFIG}, used by Codex only when it trusts the project`,
    };
  }
  return { max: CODEX.max, fallbacks, origin: fallback };
}

function sizeOf(abs: string): number {
  try {
    return statSync(abs).size;
  } catch {
    return 0;
  }
}

const dirOf = (rel: string): string => rel.split("/").slice(0, -1).join("/");
const chainTo = (dir: string): string =>
  dir ? `from the project root to ${dir}/` : "at the project root";

/** The file Codex loads in each directory: the first non-empty one in its documented order. */
function codexFiles(
  root: string,
  files: string[],
  order: string[],
): Map<string, { rel: string; bytes: number }> {
  const byDir = new Map<string, { rel: string; bytes: number; rank: number }>();
  for (const rel of files) {
    const rank = order.indexOf(rel.split("/").at(-1)!);
    if (rank < 0) continue;
    const bytes = sizeOf(join(root, ...rel.split("/")));
    if (bytes === 0) continue;
    const dir = dirOf(rel);
    const held = byDir.get(dir);
    if (!held || rank < held.rank) byDir.set(dir, { rel, bytes, rank });
  }
  return new Map([...byDir].map(([d, v]) => [d, { rel: v.rel, bytes: v.bytes }]));
}

function codexFindings(root: string, files: string[], cfg: CodexConfig): string[] {
  const order = ["AGENTS.override.md", "AGENTS.md", ...cfg.fallbacks];
  const byDir = codexFiles(root, files, order);
  const findings: string[] = [];
  for (const [dir, own] of [...byDir].sort(([a], [b]) => a.localeCompare(b))) {
    const parts = dir ? dir.split("/") : [];
    let before = 0;
    for (let i = 0; i < parts.length; i++) {
      before += byDir.get(parts.slice(0, i).join("/"))?.bytes ?? 0;
    }
    const chain = before + own.bytes;
    if (chain <= cfg.max) continue;
    const why = `the AGENTS.md chain ${chainTo(dir)} is ${n(chain)} bytes, over the ${n(cfg.max)}-byte limit`;
    findings.push(
      before >= cfg.max
        ? `Codex: ${own.rel} is not read: ${why}`
        : `Codex: ${own.rel} is read only to byte ${n(cfg.max - before)} of ${n(own.bytes)}: ${why}`,
    );
  }
  return findings;
}

/** A root `.claude/rules/` file loads on demand when its frontmatter has `paths:`. */
function pathScoped(text: string): boolean {
  const m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  return m !== null && /^paths\s*:/m.test(m[1]!);
}

const isMemory = (file: string): boolean => file === "CLAUDE.md" || file === "CLAUDE.local.md";

/** A file the docs say loads on demand: a subdirectory memory file, or an on-demand rules file. */
function loadsOnDemand(parts: string[], text: string | null): boolean {
  const file = parts.at(-1)!;
  if (isMemory(file)) return parts.length > 1 && !(parts.length === 2 && parts[0] === ".claude");
  const ruleAt = parts.findIndex((p, i) => p === ".claude" && parts[i + 1] === "rules");
  if (ruleAt > 0) return true;
  return ruleAt === 0 && text !== null && pathScoped(text);
}

/** The on-demand finding for one file, or null when it fits. */
function onDemandFinding(rel: string, text: string | null, bytes: number): string | null {
  // Over the 1 MB read bound a file is over 40,000 characters in any encoding.
  const chars = text === null ? null : [...text].length;
  const over = chars === null ? bytes > CLAUDE_ON_DEMAND.max * 4 : chars > CLAUDE_ON_DEMAND.max;
  if (!over) return null;
  const size = chars === null ? `${n(bytes)} bytes` : `${n(chars)} characters`;
  return `Claude Code: ${rel} is read only in part: it loads on demand and is ${size}, over the ${n(CLAUDE_ON_DEMAND.max)}-character limit (200K context window)`;
}

function claudeFindings(root: string, files: string[]): string[] {
  const findings: string[] = [];
  for (const rel of files) {
    const parts = rel.split("/");
    const abs = join(root, ...parts);
    const bytes = sizeOf(abs);
    if (isMemory(parts.at(-1)!) && bytes > CLAUDE_SKIP.max) {
      findings.push(
        `Claude Code: ${rel} is not read: it is ${n(bytes)} bytes, over the ${n(CLAUDE_SKIP.max)}-byte (4 MiB) limit`,
      );
      continue;
    }
    const text = readInstructionFile(abs);
    if (!loadsOnDemand(parts, text)) continue;
    const finding = onDemandFinding(rel, text, bytes);
    if (finding) findings.push(finding);
  }
  return findings;
}

/** The row for the project at `root`. */
export function checkInstructionReadLimits(root: string): SecurityCheckResult {
  const cfg = codexConfig(root);
  const codexNames = new Set(["AGENTS.override.md", "AGENTS.md", ...cfg.fallbacks]);
  const scan = discoverInstructionFiles(root, (rel) => {
    const parts = rel.split("/");
    const file = parts.at(-1)!;
    if (codexNames.has(file) || file === "CLAUDE.md" || file === "CLAUDE.local.md") return true;
    return (
      file.endsWith(".md") && parts.some((p, i) => p === ".claude" && parts[i + 1] === "rules")
    );
  });
  if (scan.files.length === 0 && scan.coverageGaps.length === 0) {
    return {
      ...BASE,
      status: "skip",
      detail: "no AGENTS.md, CLAUDE.md or .claude/rules files in the project",
    };
  }
  const findings = [...codexFindings(root, scan.files, cfg), ...claudeFindings(root, scan.files)];
  const limits = `Codex AGENTS.md chain ${n(cfg.max)} bytes (${cfg.origin}); Claude Code on-demand files ${n(CLAUDE_ON_DEMAND.max)} characters, CLAUDE.md 4 MiB`;
  const notCovered = `not covered: ${NOT_COVERED} (no documented limit read)`;
  const gaps = scan.coverageGaps.length
    ? `; scan incomplete: ${[...new Set(scan.coverageGaps.map((g) => `${g.path} (${g.reason})`))].slice(0, 3).join(", ")}`
    : "";
  const partial = scan.coverageGaps.length ? { scanIncomplete: true as const } : {};
  if (findings.length) {
    return {
      ...BASE,
      ...partial,
      status: "warn",
      severity: "low",
      hasFindings: true,
      detail: `${plural(findings.length, "file")} past a documented harness read limit. Limits: ${limits}; ${notCovered}${gaps}`,
      files: findings.slice(0, SHOWN),
      suggestion:
        "Move the text a harness does not reach: shorten the root AGENTS.md or move its sections into the nested files they apply to, and split an on-demand Claude Code file into several rules files. For Codex, raising project_doc_max_bytes also works.",
    };
  }
  return {
    ...BASE,
    ...partial,
    status: gaps ? "warn" : "pass",
    detail: `${plural(scan.files.length, "instruction file")} within the documented limits. Limits: ${limits}; ${notCovered}${gaps}`,
  };
}
