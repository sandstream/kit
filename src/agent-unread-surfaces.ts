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
import { lstatSync, statSync } from "node:fs";
import { join } from "node:path";

import { codexHome } from "./agent-audit-user.js";
import type { SecurityCheckResult } from "./security-types.js";
import {
  unreadLabel,
  unreadPaths,
  type HarnessBase,
  type HarnessPath,
} from "./utils/harness-paths.js";

function present(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

/** A table folder must be a folder: a `.clinerules` file is read as instructions, a folder is not. */
function presentAs(path: string, h: HarnessPath): boolean {
  if (h.shape === "file") return present(path);
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Each project folder or file from the harness table (src/utils/harness-paths.ts) that no kit reader
 * opens and that is present under `root`, as `<path> (<harness>)`. Project skill folders are named by
 * the skill posture instead.
 */
export function unreadRuleDirs(root: string): string[] {
  return unreadPaths({ base: "project" })
    .filter((h) => h.surface !== "skills" && presentAs(join(root, ...h.parts), h))
    .map((h) => unreadLabel(h));
}

/** User-level MCP configs whose server entries no kit surface reads, as `<shown path> (<what>)`. */
export function unreadUserMcpConfigs(home: string, env: Record<string, unknown>): string[] {
  const claudeDir = typeof env.CLAUDE_CONFIG_DIR === "string" && env.CLAUDE_CONFIG_DIR.trim();
  const claude = claudeDir
    ? { file: join(claudeDir, ".claude.json"), shown: "$CLAUDE_CONFIG_DIR/.claude.json" }
    : { file: join(home, ".claude.json"), shown: "~/.claude.json" };
  const codex = codexHome(home, env);
  const out: string[] = [];
  const unread = (base: HarnessBase, file: string) =>
    unreadPaths({ surface: "mcp", base }).some((h) => h.parts.join("/") === file);
  if (unread("home", ".claude.json") && present(claude.file))
    out.push(
      `${claude.shown} (Claude Code MCP servers: local scope, and user scope unless run from the home directory)`,
    );
  if (unread("codex-home", "config.toml") && present(join(codex.dir, "config.toml")))
    out.push(
      `${codex.shown}/config.toml (Codex [mcp_servers], unless run from the home directory)`,
    );
  return out;
}

/** User-level folders from the table that no kit reader opens: Gemini CLI's commands, other harnesses' skills. */
function unreadUserDirs(home: string, env: Record<string, unknown>): string[] {
  const codex = codexHome(home, env);
  return unreadPaths({ base: ["home", "codex-home"] })
    .filter((h) => h.surface !== "mcp")
    .filter((h) => presentAs(join(h.base === "home" ? home : codex.dir, ...h.parts), h))
    .map((h) => unreadLabel(h, codex.shown));
}

/** One informational row naming what is present and not read; none when nothing is. */
export function unreadSurfaceRows(
  root: string,
  home: string,
  env: Record<string, unknown> = {},
): SecurityCheckResult[] {
  const dirs = [...unreadRuleDirs(root), ...unreadUserDirs(home, env)];
  const mcp = unreadUserMcpConfigs(home, env);
  if (dirs.length + mcp.length === 0) return [];
  const parts = [
    dirs.length ? `agent folders and files ${dirs.join(", ")}` : "",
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
