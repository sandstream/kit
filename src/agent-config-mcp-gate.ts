/**
 * Wiring `kit gate-mcp` (src/gate-mcp.ts) into Claude Code and Codex, and reading it back.
 *
 * The matcher is a regular expression in both. Claude Code reads a matcher with any character
 * besides letters, digits, `_`, `-`, spaces, `,` and `|` as one, and says of MCP tools: "The `.*` is
 * required" (https://code.claude.com/docs/en/hooks, "Matcher patterns" and "Match MCP tools"; a
 * plugin's server is `mcp__plugin_<plugin>_<server>__<tool>`, selected too). Codex: "The `matcher`
 * field is a regex string", and its PreToolUse sees "MCP tools called by the model", code mode
 * included, but not "direct calls from MCP Apps" (https://learn.chatgpt.com/docs/hooks, "Tool
 * coverage", read 2026-12-21). Codex runs a new hook only after the person trusts it.
 *
 * `gate-mcp` is written with `gate-bash`, by the same `kit agent-config` run and in the same file,
 * so an install from before it gets it on the next run. In Codex it is a block of its own, appended,
 * so the hooks the person already trusted keep their index and hash.
 *
 * Not covered: every other harness kit wires (Gemini CLI, Cursor, Amazon Q, Kiro, Factory Droid,
 * Augment, Antigravity, OpenCode, Cline, Copilot CLI).
 */
import { readFileSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";
import { codexHome } from "./agent-audit-user.js";
import type { HookInstallResult } from "./agent-gate-installers.js";
import { codexGateTomlBlock, replaceTomlGateCommand } from "./agent-config.js";
import { codexMatcherSelects } from "./agent-config-codex-egress.js";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import type { HarnessEnv } from "./claude-config-home.js";
import { codexKitHooks } from "./codex-hook-trust.js";
import { addOrchestrationGateGroup, matcherSelects } from "./gate-bash-matcher.js";
import { userSettingsPath } from "./gate-liveness-user.js";
import { groupsIn, preToolUseGroups, type PreToolUseGroup } from "./gate-settings.js";
import { kitSubcommandInvocation } from "./kit-gate-command.js";
import { isOrchestrationMatcher } from "./orchestration-mcp-tools.js";

/** The matcher kit writes for `gate-mcp`, in Claude Code and in Codex: every MCP tool. */
export const MCP_GATE_MATCHER = "^mcp__.*";

/** Tool names a matcher for every MCP tool must select. */
const PROBES = ["mcp__a__b", "mcp__plugin_kit_server__merge_pull_request", "mcp__x-1__Get-It"];

type Hook = NonNullable<PreToolUseGroup["hooks"]>[number] & { onFailure?: string; async?: boolean };

const holds =
  (sub: string) =>
  (h: { command?: unknown }): boolean =>
    typeof h.command === "string" && commandIncludesSubcommand(h.command, sub);
const isMcpGate = holds("gate-mcp");
const isBashGate = holds("gate-bash");
const CLAUDE = "Claude Code's settings";
const selectsMcp = (g: PreToolUseGroup): boolean =>
  PROBES.every((tool) => matcherSelects(g.matcher, tool));

/** The gate-bash command with its verb changed: the same wrapper, entry or portable line. */
function mcpCommand(bashCommand: string): string {
  const at = bashCommand.lastIndexOf("gate-bash");
  return `${bashCommand.slice(0, at)}gate-mcp${bashCommand.slice(at + "gate-bash".length)}`;
}

/** Refresh the gate-mcp hooks to `desired`, failing closed. Returns whether one changed. */
function refresh(groups: PreToolUseGroup[], desired: string): boolean {
  let changed = false;
  for (const h of groups.flatMap((g) => (g.hooks ?? []) as Hook[]).filter(isMcpGate)) {
    if (h.command === desired && (h.onFailure === "block" || h.async)) continue;
    Object.assign(h, { command: desired, ...(h.async ? {} : { onFailure: "block" }) });
    changed = true;
  }
  return changed;
}

/**
 * The groups kit writes for MCP tools beside the shell gate: `gate-bash` for the tools that start an
 * agent (`addOrchestrationGateGroup`), and `gate-mcp` for every MCP tool. `bashHook` is kit's
 * gate-bash entry. A gate-mcp whose matcher misses tools is left, and one that selects all is added.
 * Returns whether anything changed.
 */
export function addMcpGateGroups(groups: PreToolUseGroup[], bashHook: Hook): boolean {
  const orchestration = addOrchestrationGateGroup(groups, bashHook);
  const command = mcpCommand(bashHook.command);
  const refreshed = refresh(groups, command);
  if (groups.some((g) => selectsMcp(g) && (g.hooks ?? []).some(isMcpGate)))
    return orchestration || refreshed;
  groups.push({ matcher: MCP_GATE_MATCHER, hooks: [{ ...bashHook, command }] });
  return true;
}

/** kit's gate-mcp in a Codex config's text, on a matcher that selects every MCP tool. Pure. */
function codexMcpWired(configToml: string): boolean {
  return codexKitHooks(configToml).some(
    (h) => h.gate === "gate-mcp" && PROBES.every((tool) => codexMatcherSelects(h.matcher, tool)),
  );
}

/** A Codex config with kit's gate-mcp refreshed, and its block appended when it is missing. */
export function withCodexMcpGate(existing: string): string {
  const desired = kitSubcommandInvocation("gate-mcp");
  const refreshed = replaceTomlGateCommand(existing, "gate-mcp", desired);
  return codexMcpWired(refreshed)
    ? refreshed
    : refreshed + codexGateTomlBlock(MCP_GATE_MATCHER, desired);
}

/** Add gate-mcp to the project's Codex config that `installed` (gate-bash) just wrote. */
export async function addCodexMcpGate(
  cwd: string,
  installed: HookInstallResult,
): Promise<HookInstallResult> {
  if (installed.action === "skipped" || installed.action === "failed") return installed;
  const path = resolve(cwd, ".codex", "config.toml");
  try {
    const existing = await readFile(path, "utf-8");
    const next = withCodexMcpGate(existing);
    if (next === existing) return installed;
    parseToml(next); // a config that cannot take the block is left as it was
    await writeFile(path, next, "utf-8");
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    return { ...installed, action: "failed", detail: `gate-mcp not written: ${why}` };
  }
  if (installed.action === "created") return installed;
  const detail = "gate-mcp now runs for every MCP tool";
  const lookalikes = /; left \d+ gate-bash look-alike.*$/.exec(installed.detail ?? "")?.[0] ?? "";
  return { ...installed, action: "updated", detail: `${detail}${lookalikes}` };
}

/** Whether gate-mcp runs for every MCP tool in Claude Code here: project or user settings. */
export function claudeMcpGateWired(cwd: string, home?: string, env?: HarnessEnv): boolean {
  const project = preToolUseGroups(resolve(cwd, ".claude", "settings.json"));
  return [...project, ...groupsIn(userSettingsPath(home, env))].some(
    (g) => selectsMcp(g) && (g.hooks ?? []).some(isMcpGate),
  );
}

function textOf(path: string): string {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return "";
  }
}

/** kit's Codex shell gate is in the project's config, and gate-mcp in neither Codex config. */
function codexMcpMissing(cwd: string, home: string, env: Record<string, unknown>): boolean {
  const project = textOf(resolve(cwd, ".codex", "config.toml"));
  const shell = codexKitHooks(project).some(
    (h) => h.gate === "gate-bash" && !isOrchestrationMatcher(h.matcher),
  );
  if (!shell || codexMcpWired(project)) return false;
  return !codexMcpWired(textOf(join(codexHome(home, env).dir, "config.toml")));
}

/**
 * The `enforcement gate liveness` failure when gate-bash is wired and gate-mcp is not, or no longer
 * selects every MCP tool, in Claude Code or in Codex; null when neither is missing it.
 */
export function mcpGateLivenessDetail(
  cwd: string,
  installGate: boolean,
  home: string = homedir(),
  env: Record<string, unknown> = process.env,
): string | null {
  const missing = [
    ...(installGate && !claudeMcpGateWired(cwd, home, env) ? [CLAUDE] : []),
    ...(codexMcpMissing(cwd, home, env) ? [".codex/config.toml"] : []),
  ];
  if (missing.length === 0) return null;
  // Gates that live in the user's settings alone are written, and repaired, by the --user form.
  const project = preToolUseGroups(resolve(cwd, ".claude", "settings.json"));
  const inProject = project.some((g) => (g.hooks ?? []).some(isBashGate));
  const fix = missing.length === 1 && missing[0] === CLAUDE && !inProject ? " --user" : "";
  return `MCP gate (gate-mcp) is not wired for every MCP tool in ${missing.join(" or ")}, so a secret in an MCP tool's arguments and a merge or approval through a forge's MCP tools are not refused. Run: kit agent-config${fix}`;
}
