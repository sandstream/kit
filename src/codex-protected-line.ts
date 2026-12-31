/**
 * The last line `kit agent-config` prints when Codex will not run a gate kit wrote. Codex skips a
 * hook until a person trusts it in /hooks, so "updated" alone reads as protected while every command
 * still runs ungated. The step was in the output already, in the middle of forty lines, and a user
 * missed it: an install reached npm (2026-12-31).
 *
 * `kit setup` printed a green mark for the gate and no step at all. One line, with the exact commands,
 * because a hook that only looks like kit's must not be trusted.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { codexHome } from "./agent-audit-user.js";
import { codexGateStatus, codexGateTrust, type CodexGateHook } from "./codex-hook-trust.js";
import { isOrchestrationMatcher } from "./orchestration-mcp-tools.js";

type JudgedHook = CodexGateHook & { trust: string };

/** A trusted gate that judges shell commands: the one an install or a force push meets. */
const judgesShell = (h: JudgedHook): boolean =>
  h.gate === "gate-bash" && h.trust === "trusted" && !isOrchestrationMatcher(h.matcher);

/** kit's hooks in Codex's user config, which Codex runs in every project. */
function userHooks(home: string, env: Record<string, unknown>): JudgedHook[] {
  const file = join(codexHome(home, env).dir, "config.toml");
  try {
    const text = readFileSync(file, "utf-8");
    return codexGateTrust(file, text, text);
  } catch {
    return [];
  }
}

/** The line for `hooks`, or null when Codex runs them all or kit wrote none. Pure. */
function lineFor(hooks: JudgedHook[], shellJudged: boolean): string | null {
  const pending = hooks.filter((h) => h.trust !== "trusted");
  if (pending.length === 0) return null;
  const commands = [...new Set(pending.map((h) => `\`${h.command}\``))].join(" and ");
  const state = shellJudged
    ? "Codex does not run all of kit's gates yet"
    : "Codex is NOT protected yet";
  return `${state}: open Codex, type /hooks and trust the PreToolUse rows whose command is exactly ${commands}. Then PreToolUse shows as many active as installed.`;
}

/** The line after `kit agent-config --user`. */
export function codexUserLine(home: string, env: Record<string, unknown>): string | null {
  const hooks = userHooks(home, env);
  return lineFor(hooks, hooks.some(judgesShell));
}

/** The line after `kit agent-config` in a project: a trusted user-level gate judges there too. */
export function codexProjectLine(
  root: string,
  home: string,
  env: Record<string, unknown>,
): string | null {
  const status = codexGateStatus(root, home, env);
  if (!status) return null;
  // Codex skips a project's hooks, trusted or not, until the project itself is trusted.
  const hooks: JudgedHook[] = status.projectTrusted
    ? status.hooks
    : status.hooks.map((h) => ({ ...h, trust: "untrusted" }));
  return lineFor(hooks, [...hooks, ...userHooks(home, env)].some(judgesShell));
}
