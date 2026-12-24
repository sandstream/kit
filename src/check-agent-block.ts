/**
 * The `agent block liveness` row of `kit check`: is kit's managed block still in each rules file
 * `kit agent-config` writes, and does it still say what `KIT_INSTRUCTION` says?
 *
 * kit-research `agents-md-ignored-relevance-vs-kit` (G1): the block deleted from 2 of the 6 files
 * kit wrote, and committed, gave a passing `kit check`. Only `instruction rules removed since HEAD`
 * warned, and only before the commit. `deny rule liveness` holds kit's deny rules; this holds its
 * block the same way.
 *
 * - **Targets** are the files `kit agent-config` would write now: `detectAgentTargets`, with Cline's
 *   rules folder resolved to its `kit.md` (`rulesFileIn`). Aider's `CONVENTIONS.md` is a bespoke
 *   installer, not a target, and is not read. A target whose rules file imports another target's
 *   file (`CLAUDE.md` = `@AGENTS.md`, `blockCarriers`) is judged by the imported file, which is
 *   where `kit agent-config` writes its block and where the harness reads it.
 * - **Applies** when at least one target holds a kit block. Otherwise it skips: `kit agent-config`
 *   has not run in this checkout, or the owner removed the block everywhere on purpose.
 * - **Warns** (low) for each target whose block is missing (no file, or nothing kit wrote) or stale
 *   (a marker lost, a second copy, text that `kit agent-config` would rewrite, personal profile
 *   included, or a `CLAUDE.md` of kit's own that keeps Claude Code from reading `AGENTS.md`). It never fails: a rules file is the owner's, and escalating is the owner's call.
 *
 * Read-only and deterministic: it reads the target files and `.kit.toml`, and runs nothing.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  KIT_INSTRUCTION,
  blockCarriers,
  detectAgentTargets,
  loadUserRulesProfile,
  upsertKitBlock,
  type UserRulesProfile,
} from "./agent-config.js";
import { gateAwareInstruction } from "./agent-instruction-block.js";
import { hasBlock } from "./agent-block-segments.js";
import { needsAgentsImport } from "./agent-block-agents-import.js";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "agent block liveness";
const REPAIR = "Run: kit agent-config (it rewrites the kit block and keeps the rest of each file)";

type BlockState = "current" | "stale" | "missing";

interface TargetState {
  agent: string;
  file: string;
  state: BlockState;
}

function readOrNull(path: string): string | null {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

/** The state of the kit block in `content`, against what `kit agent-config` writes. */
function blockState(
  content: string | null,
  userRules: UserRulesProfile | null,
  baseInstruction: string,
): BlockState {
  if (content === null || !hasBlock(content, [KIT_INSTRUCTION])) return "missing";
  return upsertKitBlock(content, userRules, undefined, baseInstruction).action === "unchanged"
    ? "current"
    : "stale";
}

/** The personal profile `kit agent-config` would add, from `.kit.toml`; null when none or unreadable. */
async function configuredUserRules(root: string): Promise<UserRulesProfile | null> {
  try {
    const { loadConfig } = await import("./config.js");
    const config = await loadConfig(resolve(root, ".kit.toml"));
    return (await loadUserRulesProfile(config, root)).profile;
  } catch {
    return null;
  }
}

function listed(states: TargetState[]): string {
  return states.map((s) => `${s.file} (${s.agent})`).join(", ");
}

/**
 * The row. `cwd` is the governed root. `userRules` is the personal profile the block carries;
 * left undefined it is read from `.kit.toml` as `kit agent-config` reads it.
 */
export async function checkAgentBlock(
  cwd: string = process.cwd(),
  userRules?: UserRulesProfile | null,
): Promise<SecurityCheckResult> {
  const profile = userRules === undefined ? await configuredUserRules(cwd) : userRules;
  const targets = detectAgentTargets(cwd);
  const hidesAgentsMd = needsAgentsImport(cwd, targets, KIT_INSTRUCTION);
  const states: TargetState[] = blockCarriers(cwd, targets)
    .map(({ agent, file, via }) => {
      const read = via ?? file;
      const baseInstruction = gateAwareInstruction(KIT_INSTRUCTION, read, { cwd });
      const found = blockState(readOrNull(resolve(cwd, read)), profile, baseInstruction);
      const state = found === "current" && hidesAgentsMd && read === "CLAUDE.md" ? "stale" : found;
      return via === undefined
        ? { agent, file, state }
        : { agent: `${agent}, through ${file}`, file: via, state };
    })
    .sort((a, b) => a.file.localeCompare(b.file));
  const base = { category: "exposure", name: NAME } as const;
  if (states.every((s) => s.state === "missing")) {
    return {
      ...base,
      status: "skip",
      detail: "kit agent-config has not written its block to any rules file in this checkout",
    };
  }
  const current = states.filter((s) => s.state === "current").length;
  const counted = `current in ${current} of ${states.length} rules files`;
  const missing = states.filter((s) => s.state === "missing");
  const stale = states.filter((s) => s.state === "stale");
  if (missing.length + stale.length === 0) {
    return { ...base, status: "pass", detail: `kit block ${counted}: ${listed(states)}` };
  }
  const parts = [
    missing.length ? `missing from ${listed(missing)}` : "",
    stale.length ? `stale in ${listed(stale)}` : "",
  ].filter(Boolean);
  return {
    ...base,
    status: "warn",
    severity: "low",
    detail: `kit block ${parts.join("; ")} (${counted}). An agent reading only that file is not told how kit works here`,
    files: [...missing, ...stale].map((s) => s.file),
    suggestion: REPAIR,
  };
}
