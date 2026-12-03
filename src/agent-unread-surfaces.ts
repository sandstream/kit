/**
 * Agent files that are present on this machine or in this repository and that kit does not read.
 *
 * kit-research `safe-anything-vs-kit`: one override line in each of six other-harness rule folders
 * gave `no agent instruction files found`, and an `npx -y` MCP server in `~/.claude.json` or
 * `~/.codex/config.toml` gave `no issues in 0 agent config(s)`. Silence there read as a clean
 * result. This names the gap; it adds no coverage. A row is informational (`skip`): counted and
 * named, never a failure.
 *
 * Only presence is checked: nothing in these files is opened or read.
 */
import { lstatSync } from "node:fs";
import { join } from "node:path";

import { codexHome } from "./agent-audit-user.js";
import type { SecurityCheckResult } from "./check-security.js";

/** Rule and command folders other harnesses load as instructions, which `kit triage instructions` does not walk. */
const RULE_DIRS: { parts: string[]; harness: string }[] = [
  { parts: [".clinerules"], harness: "Cline" },
  { parts: [".windsurf", "rules"], harness: "Windsurf" },
  { parts: [".roo", "rules"], harness: "Roo Code" },
  { parts: [".kiro", "steering"], harness: "Kiro" },
  { parts: [".github", "instructions"], harness: "GitHub Copilot" },
  { parts: [".github", "prompts"], harness: "GitHub Copilot" },
  // Custom commands (geminicli.com/docs/cli/custom-commands): a TOML `prompt` where `!{…}` runs a
  // shell command while the prompt is built. kit-research `gemini-cli-actions-cve-2026-85259-vs-kit`.
  {
    parts: [".gemini", "commands"],
    harness: "Gemini CLI custom commands; `!{…}` in one runs shell",
  },
];

function present(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

/** Each other-harness rule folder (or `.clinerules` file) under `root`, as `<path> (<harness>)`. */
export function unreadRuleDirs(root: string): string[] {
  return RULE_DIRS.filter(({ parts }) => present(join(root, ...parts))).map(
    ({ parts, harness }) => `${parts.join("/")} (${harness})`,
  );
}

/** User-level MCP configs whose server entries no kit surface reads, as `<shown path> (<what>)`. */
export function unreadUserMcpConfigs(home: string, env: Record<string, unknown>): string[] {
  const claudeDir = typeof env.CLAUDE_CONFIG_DIR === "string" && env.CLAUDE_CONFIG_DIR.trim();
  const claude = claudeDir
    ? { file: join(claudeDir, ".claude.json"), shown: "$CLAUDE_CONFIG_DIR/.claude.json" }
    : { file: join(home, ".claude.json"), shown: "~/.claude.json" };
  const codex = codexHome(home, env);
  const out: string[] = [];
  if (present(claude.file))
    out.push(
      `${claude.shown} (Claude Code MCP servers: local scope, and user scope unless run from the home directory)`,
    );
  if (present(join(codex.dir, "config.toml")))
    out.push(
      `${codex.shown}/config.toml (Codex [mcp_servers], unless run from the home directory)`,
    );
  return out;
}

/** Gemini CLI also loads user commands from `~/.gemini/commands`, in every project. */
function unreadUserCommandDirs(home: string): string[] {
  return present(join(home, ".gemini", "commands"))
    ? ["~/.gemini/commands (Gemini CLI user custom commands; `!{…}` in one runs shell)"]
    : [];
}

/** One informational row naming what is present and not read; none when nothing is. */
export function unreadSurfaceRows(
  root: string,
  home: string,
  env: Record<string, unknown> = {},
): SecurityCheckResult[] {
  const dirs = [...unreadRuleDirs(root), ...unreadUserCommandDirs(home)];
  const mcp = unreadUserMcpConfigs(home, env);
  if (dirs.length + mcp.length === 0) return [];
  const parts = [
    dirs.length ? `rule and command folders ${dirs.join(", ")}` : "",
    mcp.length ? `MCP server entries in ${mcp.join(", ")}` : "",
  ].filter(Boolean);
  return [
    {
      category: "exposure",
      name: "agent files kit does not read",
      status: "skip",
      detail: `present but not read: ${parts.join("; ")}. A line or server there gets no row from kit, so no row is not a pass`,
      suggestion: "read these yourself, or run `kit triage instructions` on each file's text",
    },
  ];
}
