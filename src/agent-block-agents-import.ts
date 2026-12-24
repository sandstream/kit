/**
 * A `CLAUDE.md` that kit creates must not hide the project's `AGENTS.md` from Claude Code.
 *
 * Claude Code reads `AGENTS.md` by itself only while no `CLAUDE.md`, `.claude/CLAUDE.md` or
 * `CLAUDE.local.md` exists (code.claude.com/docs/en/memory, read 2026-12-24; Claude Code v2.1.277 or
 * later). kit wrote a `CLAUDE.md` with only its own block into a project that had only an `AGENTS.md`,
 * and from then on Claude Code did not load the project's rules. The page's own answer is a
 * `CLAUDE.md` that imports it, which also works in versions that never read `AGENTS.md`.
 */
import { existsSync, readFileSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { withoutBlock } from "./agent-block-segments.js";
import type { AgentTarget } from "./agent-config.js";

const AGENTS_IMPORT = "@AGENTS.md\n";

function textOf(cwd: string, file: string): string | null {
  try {
    return readFileSync(resolve(cwd, file), "utf-8");
  } catch {
    return null;
  }
}

/**
 * True when `CLAUDE.md` is missing or holds nothing but kit's block, `AGENTS.md` holds rules of the
 * project's own, and no other file already makes Claude Code skip `AGENTS.md`. `kitText` is the
 * text of kit's block.
 */
export function needsAgentsImport(
  cwd: string,
  targets: readonly AgentTarget[],
  kitText: string,
): boolean {
  const isBlank = (text: string): boolean => withoutBlock(text, [kitText]).trim() === "";
  const files = new Set(targets.map((t) => t.file));
  if (!files.has("CLAUDE.md") || !files.has("AGENTS.md")) return false;
  if ([".claude/CLAUDE.md", "CLAUDE.local.md"].some((f) => existsSync(resolve(cwd, f))))
    return false;
  const agents = textOf(cwd, "AGENTS.md");
  if (agents === null || isBlank(agents)) return false;
  const claude = textOf(cwd, "CLAUDE.md");
  return claude === null ? !existsSync(resolve(cwd, "CLAUDE.md")) : isBlank(claude);
}

/** Write the import where it is needed; true when it was written. */
export async function writeAgentsImport(
  cwd: string,
  targets: readonly AgentTarget[],
  kitText: string,
): Promise<boolean> {
  if (!needsAgentsImport(cwd, targets, kitText)) return false;
  await writeFile(resolve(cwd, "CLAUDE.md"), AGENTS_IMPORT, "utf-8");
  return true;
}
