/**
 * Gate-aware rendering for `KIT_INSTRUCTION` (`poteto-pyramid-consumer-prose-vs-kit`).
 *
 * When Claude Code has `gate-env` wired in `.claude/settings.json` (or `.claude/settings.local.json`),
 * `gate-env` deterministically blocks plaintext `.env*` writes on Claude Code, so `CLAUDE.md`
 * drops the redundant `.env*` prohibition prose while `AGENTS.md` and other ungated harnesses keep
 * the full line. `KIT_INSTRUCTION` itself remains unchanged as the canonical ungated block.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const ENV_PROSE_FULL =
  "- Secrets: `kit secrets` (vault-backed); placeholders go in `.env.example`, never write a secret value into `.env*` yourself.";
const ENV_PROSE_GATED =
  "- Secrets: `kit secrets` (vault-backed); placeholders go in `.env.example`.";

const CLAUDE_SETTINGS_FILES = [".claude/settings.json", ".claude/settings.local.json"] as const;

function settingsHasEnvGate(raw: string): boolean {
  try {
    const parsed = JSON.parse(raw) as {
      hooks?: { PreToolUse?: Array<{ hooks?: Array<{ command?: unknown }> }> };
    };
    const groups = parsed.hooks?.PreToolUse;
    if (!Array.isArray(groups)) return false;
    return groups.some(
      (g) =>
        Array.isArray(g?.hooks) &&
        g.hooks.some((h) => typeof h?.command === "string" && /\bgate-env\b/.test(h.command)),
    );
  } catch {
    return false;
  }
}

/** True when the repo's Claude Code settings wire `kit gate-env` on PreToolUse. Pure I/O. */
export function hasClaudeEnvWriteGate(cwd: string): boolean {
  for (const rel of CLAUDE_SETTINGS_FILES) {
    try {
      if (settingsHasEnvGate(readFileSync(resolve(cwd, rel), "utf8"))) return true;
    } catch {
      /* absent or unreadable */
    }
  }
  return false;
}

/**
 * Render the base instruction text for `targetFile` given which deterministic gates are wired in
 * `cwd`. Only `CLAUDE.md` drops the `.env*` prose when `gate-env` is wired; `AGENTS.md` and other
 * harnesses keep the full text. Pure when `envGateWired` is supplied explicitly.
 */
export function gateAwareInstruction(
  base: string,
  targetFile: string,
  opts: { cwd?: string; envGateWired?: boolean } = {},
): string {
  if (targetFile !== "CLAUDE.md") return base;
  const wired =
    opts.envGateWired !== undefined
      ? opts.envGateWired
      : opts.cwd !== undefined && hasClaudeEnvWriteGate(opts.cwd);
  if (!wired) return base;
  return base.replace(ENV_PROSE_FULL, ENV_PROSE_GATED);
}
