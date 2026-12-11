/**
 * The Claude Code matcher of the `kit gate-bash` PreToolUse hook.
 *
 * Claude Code runs shell commands through two tools, `Bash` and `PowerShell`, and both send the
 * command at `tool_input.command`. Per https://code.claude.com/docs/en/hooks ("PowerShell" tool
 * input): "Match `Bash|PowerShell` in hooks that inspect shell commands, so they cover both tools
 * ... On Windows without Git Bash, the tool is enabled automatically and Claude Code doesn't
 * register the Bash tool at all. A hook that matches only `Bash` never fires there."
 *
 * kit wrote `Bash` alone until 2026-11, so an installed gate can be stale: `kit check` names it
 * through gate liveness, and `kit agent-config` widens it in place.
 *
 * The opt-in `kit gate-egress` reads shell commands too (PowerShell's `Invoke-WebRequest` among
 * them) and the `url` of the `WebFetch` tool, so its matcher is `GATE_EGRESS_MATCHER`. It was
 * installed with `Bash` alone, then `Bash|PowerShell`, so the same reading and repair cover it,
 * keyed on its own subcommand; `kit agent-config --broker-gate` widens it.
 *
 * `gate-bash` also runs in a group of its own whose matcher selects the MCP tools that start or
 * steer another agent (`ORCHESTRATION_MCP_MATCHER`, src/orchestration-mcp-tools.ts). That group is
 * not a shell group: it is never reported stale for missing a shell tool, and never widened.
 */
import { resolve } from "node:path";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import { groupsIn, preToolUseGroups, type PreToolUseGroup } from "./gate-settings.js";
import { userSettingsPath } from "./gate-liveness-user.js";
import { isOrchestrationMatcher, ORCHESTRATION_MCP_MATCHER } from "./orchestration-mcp-tools.js";

/** The matcher kit writes for `gate-bash`: an exact-name list, not a regular expression. */
export const GATE_BASH_MATCHER = "Bash|PowerShell";

/** The matcher kit writes for `gate-egress`: the shell tools and the WebFetch tool. */
export const GATE_EGRESS_MATCHER = "Bash|PowerShell|WebFetch";

/** The Claude Code tools that run shell commands. */
const SHELL_TOOLS = ["Bash", "PowerShell"] as const;

/** The Claude Code tools each shell gate must select, and the matcher that selects them. */
const GATE_TOOLS: Record<ShellGate, { tools: readonly string[]; matcher: string }> = {
  "gate-bash": { tools: SHELL_TOOLS, matcher: GATE_BASH_MATCHER },
  "gate-egress": { tools: [...SHELL_TOOLS, "WebFetch"], matcher: GATE_EGRESS_MATCHER },
};

/**
 * Does a Claude Code matcher select `tool`? The documented rules ("Matcher patterns"): `*`, `""` or
 * omitted match all; letters, digits, `_`, `-`, spaces, `,` and `|` only is a list of exact names
 * split on `|` or `,`; anything else is an unanchored JavaScript regular expression.
 */
export function matcherSelects(matcher: string | undefined, tool: string): boolean {
  if (matcher === undefined || matcher === "" || matcher === "*") return true;
  if (/^[\w\- ,|]+$/.test(matcher)) {
    return matcher.split(/[|,]/).some((name) => name.trim() === tool);
  }
  try {
    return new RegExp(matcher).test(tool);
  } catch {
    return false; // an invalid pattern selects nothing
  }
}

/** The kit gates that read a shell command, and so need both Claude Code shell tools. */
export type ShellGate = "gate-bash" | "gate-egress";

const isGate =
  (sub: ShellGate) =>
  (hook: { command?: unknown }): boolean =>
    typeof hook.command === "string" && commandIncludesSubcommand(hook.command, sub);
const holdsGate = (sub: ShellGate) => (g: PreToolUseGroup) =>
  !isOrchestrationMatcher(g.matcher) && (g.hooks ?? []).some(isGate(sub));
const covers =
  (sub: ShellGate) =>
  (g: PreToolUseGroup): boolean =>
    GATE_TOOLS[sub].tools.every((tool) => matcherSelects(g.matcher, tool));

/**
 * The matchers of a shell gate's groups that miss a Claude Code shell tool, or `[]` when the
 * active groups together already cover every required tool (for example a git-tracked
 * `.claude/settings.json` still carrying `Bash` alongside `.claude/settings.local.json` carrying
 * `Bash|PowerShell` after `kit agent-config`).
 */
export function staleShellGateMatchers(
  groups: PreToolUseGroup[],
  sub: ShellGate = "gate-bash",
): string[] {
  const gateGroups = groups.filter(holdsGate(sub));
  if (gateGroups.length === 0) return [];
  const allCovered = GATE_TOOLS[sub].tools.every((tool) =>
    gateGroups.some((g) => matcherSelects(g.matcher, tool)),
  );
  if (allCovered) return [];
  const coversTools = covers(sub);
  return gateGroups.filter((g) => !coversTools(g)).map((g) => g.matcher ?? "");
}

/** The matchers of `gate-bash` groups that miss a Claude Code shell tool. */
export function staleGateBashMatchers(groups: PreToolUseGroup[]): string[] {
  return staleShellGateMatchers(groups, "gate-bash");
}

/**
 * Stale `gate-bash` matchers in the project's `.claude/settings*.json` and the user-level
 * `~/.claude/settings.json`, each once.
 */
export function staleGateBashMatchersFor(
  cwd: string,
  home?: string,
  sub: ShellGate = "gate-bash",
): string[] {
  const project = preToolUseGroups(resolve(cwd, ".claude", "settings.json"));
  const user = groupsIn(userSettingsPath(home));
  return [...new Set(staleShellGateMatchers([...project, ...user], sub))];
}

/**
 * The `enforcement gate liveness` failure for a stale shell-gate matcher, or null. `gate-bash` is
 * checked where it is wired; the opt-in `gate-egress` only where it is wired.
 */
export function staleShellGateDetail(
  cwd: string,
  wired: { installGate: boolean; egressGate: boolean },
  home?: string,
): string | null {
  const parts: string[] = [];
  const repair = new Set<string>();
  // The project command rewrites the project file only; a stale group in ~/.claude/settings.json is
  // repaired by the `--user` form, which `kit agent-config --user --broker-gate` writes gate-egress with.
  const gates: [ShellGate, string, boolean, string, string][] = [
    [
      "gate-bash",
      "install-gate (gate-bash)",
      wired.installGate,
      "kit agent-config",
      "kit agent-config --user",
    ],
    [
      "gate-egress",
      "egress gate (gate-egress)",
      wired.egressGate,
      "kit agent-config --broker-gate",
      "kit agent-config --user --broker-gate",
    ],
  ];
  for (const [sub, label, isWired, fix, userFix] of gates) {
    if (!isWired) continue;
    const project = staleShellGateMatchers(
      preToolUseGroups(resolve(cwd, ".claude", "settings.json")),
      sub,
    );
    const user = staleShellGateMatchers(groupsIn(userSettingsPath(home)), sub);
    const stale = [...new Set([...project, ...user])];
    if (stale.length === 0) continue;
    const tools = GATE_TOOLS[sub].tools;
    const needs =
      tools.length === 2
        ? `both of Claude Code's shell tools (${tools.join(", ")})`
        : `all of the Claude Code tools it reads (${tools.join(", ")})`;
    parts.push(
      `${label} matcher ${stale.map((m) => JSON.stringify(m)).join(", ")} does not select ${needs}`,
    );
    if (project.length > 0) repair.add(fix);
    if (user.length > 0) repair.add(userFix);
  }
  if (parts.length === 0) return null;
  return `${parts.join("; ")}, so a call through a missing tool is not gated. Run: ${[...repair].join(" and ")}`;
}

/**
 * Widen every stale `gate-bash` group in place so `gate-bash` runs for both shell tools, once
 * (`gate-egress`: for the shell tools and WebFetch).
 * A group holding only kit's gate takes the new matcher. A gate that shares its group with other
 * hooks moves to a group of its own, so those hooks keep their matcher. A gate that another group
 * already covers is dropped rather than duplicated. Returns whether anything changed.
 */
export function widenGateBashMatchers(
  groups: PreToolUseGroup[],
  sub: ShellGate = "gate-bash",
): boolean {
  const isGateBash = isGate(sub);
  const holdsGateBash = holdsGate(sub);
  const coversTools = covers(sub);
  const { matcher } = GATE_TOOLS[sub];
  const stale = groups.filter((g) => holdsGateBash(g) && !coversTools(g));
  let home = groups.find((g) => holdsGateBash(g) && coversTools(g));
  for (const group of stale) {
    const hooks = group.hooks ?? [];
    if (!home && hooks.every(isGateBash)) {
      group.matcher = matcher;
      home = group;
      continue;
    }
    group.hooks = hooks.filter((h) => !isGateBash(h));
    if (!home) {
      home = { matcher, hooks: hooks.filter(isGateBash) };
      groups.push(home);
    }
  }
  for (let i = groups.length - 1; i >= 0; i--) {
    if (stale.includes(groups[i]) && (groups[i].hooks ?? []).length === 0) groups.splice(i, 1);
  }
  return stale.length > 0;
}

/** `widenGateBashMatchers` for the opt-in egress gate. */
export const widenGateEgressMatchers = (groups: PreToolUseGroup[]): boolean =>
  widenGateBashMatchers(groups, "gate-egress");

/**
 * Add `hook` (kit's gate-bash) in a group of its own for the orchestration MCP tools, unless such a
 * group already runs gate-bash; a group with a matcher kit wrote before gets the current one.
 * Returns whether it changed anything.
 */
export function addOrchestrationGateGroup(
  groups: PreToolUseGroup[],
  hook: NonNullable<PreToolUseGroup["hooks"]>[number],
): boolean {
  const ours = groups.filter(
    (g) => isOrchestrationMatcher(g.matcher) && (g.hooks ?? []).some(isGate("gate-bash")),
  );
  if (ours.length > 0) {
    const stale = ours.filter((g) => g.matcher !== ORCHESTRATION_MCP_MATCHER);
    for (const g of stale) g.matcher = ORCHESTRATION_MCP_MATCHER;
    return stale.length > 0;
  }
  groups.push({ matcher: ORCHESTRATION_MCP_MATCHER, hooks: [hook] });
  return true;
}
