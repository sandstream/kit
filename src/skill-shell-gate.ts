/**
 * kit's `gate-bash` on Claude Code's `PreSkillShellCommand` hook event.
 *
 * A skill's injected shell commands (`` !`cmd` `` lines and ` ```! ` blocks, run while the skill
 * loads) do not fire PreToolUse. Per https://code.claude.com/docs/en/hooks ("PreSkillShellCommand"):
 * "Runs before an injected command, a shell command that runs while a skill or a command such as
 * `/security-review` loads. PreToolUse hooks don't fire for injected commands. To log or block
 * them with a script you already run on PreToolUse, add the script to this event too." The same
 * section asks for the matcher `Bash|PowerShell` and `onFailure: "block"`. Its input carries
 * `tool_name` and `tool_input.command`, the PreToolUse shape `kit gate-bash` reads, and an exit 2
 * blocks the command. MCP servers can now ship skills, so a vendor's skill reached the shell past
 * kit's Bash gate (kit-research mcp-shipped-skills-vs-kit).
 *
 * The event "Requires Claude Code v2.1.332 or later ... an earlier version such as v2.1.331 opens
 * each interactive terminal session with a warning dialog: `Unknown hook event
 * "PreSkillShellCommand" was ignored`". So kit reads `claude --version`, and skips the entry only
 * when that version is known to be older; an unknown version gets the entry (fail closed).
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import { GATE_BASH_MATCHER, matcherSelects } from "./gate-bash-matcher.js";
import { userSettingsPath } from "./gate-liveness-user.js";

const SKILL_SHELL_EVENT = "PreSkillShellCommand";
const MIN_VERSION: readonly [number, number, number] = [2, 1, 332];

type Version = [number, number, number];

interface GateHook {
  type?: string;
  command?: unknown;
  onFailure?: string;
  async?: boolean;
}
interface Group {
  matcher?: string;
  hooks?: GateHook[];
}

/** The `x.y.z` in `claude --version` output ("2.1.334 (Claude Code)"), or null. */
export function parseClaudeCodeVersion(text: string): Version | null {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(text);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/**
 * The installed Claude Code version, or null when it cannot be read. On Windows `claude` may be an
 * npm `.cmd` shim, which only a shell starts; the arguments are fixed, so the shell sees no input.
 */
export function claudeCodeVersion(): Version | null {
  try {
    const r = spawnSync("claude", ["--version"], {
      encoding: "utf-8",
      timeout: 5000,
      shell: process.platform === "win32",
      windowsHide: true,
    });
    return r.status === 0 ? parseClaudeCodeVersion(r.stdout ?? "") : null;
  } catch {
    return null;
  }
}

/** True only for a version known to be older than the event. Unknown is not older. */
export function predatesSkillShellEvent(version: Version | null): boolean {
  if (!version) return false;
  for (let i = 0; i < 3; i++) {
    if (version[i] !== MIN_VERSION[i]) return version[i] < MIN_VERSION[i];
  }
  return false;
}

const isGateBash = (h: GateHook): boolean =>
  typeof h.command === "string" && commandIncludesSubcommand(h.command, "gate-bash");
const coversShells = (g: Group): boolean =>
  matcherSelects(g.matcher, "Bash") && matcherSelects(g.matcher, "PowerShell");

/** Refresh every gate-bash hook on the event to `hook`'s command, failing closed. */
function refresh(groups: Group[], hook: GateHook): boolean {
  let changed = false;
  for (const h of groups.flatMap((g) => g.hooks ?? []).filter(isGateBash)) {
    if (h.command !== hook.command || (h.onFailure !== "block" && !h.async)) {
      Object.assign(h, { command: hook.command, ...(h.async ? {} : { onFailure: "block" }) });
      changed = true;
    }
  }
  return changed;
}

export interface SkillShellWiring {
  changed: boolean;
  /** Said to the person: what was skipped and why. */
  note?: string;
}

const versionText = (v: Version) => v.join(".");

/**
 * Put `hook` (kit's gate-bash, fail-closed) on `PreSkillShellCommand` with matcher
 * `Bash|PowerShell`, or refresh it there. Mutates `hooks`. Skips, with a note, when the installed
 * Claude Code is known to predate the event or the event key is not an array.
 */
export function wireSkillShellGate(
  hooks: Record<string, unknown>,
  hook: GateHook,
  version: Version | null,
): SkillShellWiring {
  const existing = hooks[SKILL_SHELL_EVENT];
  if (existing !== undefined && !Array.isArray(existing)) {
    return { changed: false, note: `hooks.${SKILL_SHELL_EVENT} is not an array; left as is` };
  }
  const groups = (existing ?? []) as Group[];
  const wired = groups.some((g) => coversShells(g) && (g.hooks ?? []).some(isGateBash));
  if (wired) return { changed: refresh(groups, hook) };
  if (predatesSkillShellEvent(version)) {
    const note = `Claude Code ${versionText(version as Version)} predates ${SKILL_SHELL_EVENT} (${versionText([...MIN_VERSION])}), so a skill's injected shell commands are not gated; update Claude Code, then re-run kit agent-config`;
    return { changed: false, note };
  }
  hooks[SKILL_SHELL_EVENT] = [...groups, { matcher: GATE_BASH_MATCHER, hooks: [hook] }];
  return { changed: true };
}

/** The event's groups in one settings file; none when it is missing or unparseable. */
function eventGroups(path: string): Group[] {
  try {
    const doc = JSON.parse(readFileSync(path, "utf-8")) as { hooks?: Record<string, unknown> };
    const groups = doc?.hooks?.[SKILL_SHELL_EVENT];
    return Array.isArray(groups) ? (groups as Group[]) : [];
  } catch {
    return [];
  }
}

/**
 * The `enforcement gate liveness` failure when gate-bash is wired on PreToolUse but not on
 * `PreSkillShellCommand` in the project's settings files or the user's, or null. Not reported
 * when the installed Claude Code is known to predate the event.
 */
export function missingSkillShellGateDetail(
  cwd: string,
  installGate: boolean,
  home?: string,
  version: () => Version | null = claudeCodeVersion,
): string | null {
  if (!installGate) return null;
  const files = [
    resolve(cwd, ".claude", "settings.json"),
    resolve(cwd, ".claude", "settings.local.json"),
    userSettingsPath(home),
  ];
  const groups = files.flatMap(eventGroups);
  if (groups.some((g) => coversShells(g) && (g.hooks ?? []).some(isGateBash))) return null;
  if (predatesSkillShellEvent(version())) return null;
  return `install-gate (gate-bash) is not wired on ${SKILL_SHELL_EVENT}, so the shell commands a skill runs while it loads (an MCP server's skill among them) are not gated. Run: kit agent-config`;
}
