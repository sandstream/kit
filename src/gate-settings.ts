/**
 * Which settings file holds the PreToolUse gates. A gate command holds a path that only exists on
 * this machine ("$HOME/.kit/bin/kit"), so it must not go into a file that is committed: on another
 * clone or in CI the hook cannot start. Claude Code merges `.claude/settings.json` and the
 * per-machine `.claude/settings.local.json`, so a gate in either one is wired.
 */
import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import {
  commandIncludesSubcommand,
  GATE_SUBCOMMANDS,
  type GateCommandObservation,
} from "./agent-config-hook-liveness.js";
import { locateJsonPathLines } from "./json-property-lines.js";
import { portableGatesMode } from "./portable-gate.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

export interface PreToolUseGroup<Command = string> {
  matcher?: string;
  hooks?: { type?: string; command: Command }[];
}

const SHARED_SETTINGS = ".claude/settings.json";
const LOCAL_SETTINGS = ".claude/settings.local.json";

/**
 * The settings file a gate is written to: the local one when the shared one is tracked by git.
 * With portable gate lines (src/portable-gate.ts) the command works on any machine that has kit,
 * so the shared file is the right place, tracked or not.
 */
export async function gateSettingsFile(cwd: string): Promise<string> {
  if (portableGatesMode(cwd)) return SHARED_SETTINGS;
  const tracked = await execFileNoThrow(
    "git",
    ["ls-files", "--error-unmatch", "--", SHARED_SETTINGS],
    {
      cwd,
      timeout: 5_000,
    },
  );
  return tracked.ok ? LOCAL_SETTINGS : SHARED_SETTINGS;
}

function parseGroups<Command>(text: string): PreToolUseGroup<Command>[] {
  try {
    const settings = JSON.parse(text) as {
      hooks?: Record<string, PreToolUseGroup<Command>[]>;
    };
    return Array.isArray(settings.hooks?.PreToolUse) ? settings.hooks.PreToolUse : [];
  } catch {
    return []; // missing or unparseable settings hold no gates
  }
}

function readSettings(path: string): string {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return "";
  }
}

/** Read the matcher and hooks from one settings file. */
export function groupsIn(path: string): PreToolUseGroup[] {
  return parseGroups(readSettings(path));
}

function projectSettingsPaths(settingsPath: string): string[] {
  return [settingsPath, join(dirname(settingsPath), "settings.local.json")];
}

/** Read the hook groups from both files Claude Code merges into its project settings. */
export function preToolUseGroups(settingsPath: string): PreToolUseGroup[] {
  return projectSettingsPaths(settingsPath).flatMap(groupsIn);
}

function hookCommands<Command>(text: string): Command[] {
  return parseGroups<Command>(text)
    .flatMap((group) => group.hooks ?? [])
    .map((hook) => hook.command);
}

/** Replace string values of command properties with the positions of their keys. */
function commandLineWitness(text: string): string {
  const token = /"(?:[^"\\]|\\.)*"|\r\n?|\n/g;
  const stringValue = /[ \t\r\n]*:[ \t\r\n]*("(?:[^"\\]|\\.)*")/dy;
  const parts: string[] = [];
  let line = 1;
  let cursor = 0;
  for (const match of text.matchAll(token)) {
    if (!match[0].startsWith('"')) {
      line++;
      continue;
    }
    if (JSON.parse(match[0]) !== "command") continue;
    stringValue.lastIndex = match.index + match[0].length;
    const interval = stringValue.exec(text)?.indices?.[1];
    if (!interval) continue;
    const [start, end] = interval;
    parts.push(text.slice(cursor, start), String(line));
    cursor = end;
  }
  return parts.join("") + text.slice(cursor);
}

/** Read one snapshot and use JSON's own key and array semantics to select the active commands. */
export function gateCommandsIn(path: string): { command: string; line?: number }[] {
  return commandPositions(readSettings(path));
}

function commandPositions(text: string): { command: string; line?: number }[] {
  const original = hookCommands<string>(text);
  if (original.length === 0) return [];
  const witnessed = hookCommands<number>(commandLineWitness(text));
  return original.flatMap((command, index) => {
    if (typeof command !== "string") return [];
    const line = witnessed[index];
    return [{ command, ...(typeof line === "number" ? { line } : {}) }];
  });
}

type ProofHook = { command: string; line?: number; matcher?: string; synchronous: boolean };
type ProofSettings = { witness: string; hooks: ProofHook[] };
const MAX_PROOF_SETTINGS_BYTES = 1024 * 1024;

function usableJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function usableProofHook(value: unknown): value is Record<string, unknown> {
  return (
    usableJsonObject(value) &&
    (value.type !== "command" || (typeof value.command === "string" && value.command.trim() !== ""))
  );
}

/** Keep the settings shape used by liveness, but require a readable known scope for proof. */
function proofHookGroups(settings: unknown): Record<string, unknown>[] | undefined {
  if (!usableJsonObject(settings)) return undefined;
  const flags = [settings.disableAllHooks, settings.allowManagedHooksOnly];
  if (flags.some((flag) => flag !== undefined && flag !== false)) return undefined;
  const hooks = settings.hooks;
  if (hooks === undefined) return [];
  if (!usableJsonObject(hooks)) return undefined;
  const toolUse = hooks.PreToolUse;
  if (toolUse === undefined) return [];
  if (!Array.isArray(toolUse) || !toolUse.every(usableJsonObject)) return undefined;
  return toolUse;
}

function proofHooks(text: string): ProofHook[] | undefined {
  const groups = proofHookGroups(JSON.parse(text));
  if (!groups) return undefined;
  const commands = commandPositions(text);
  const result: ProofHook[] = [];
  let commandIndex = 0;
  for (const { matcher, hooks } of groups) {
    if (matcher !== undefined && typeof matcher !== "string") return undefined;
    if (!Array.isArray(hooks) || !hooks.every(usableProofHook)) return undefined;
    for (const hook of hooks) {
      if (typeof hook.command !== "string") continue;
      const position = commands[commandIndex++];
      if (!position || position.command !== hook.command) return undefined;
      result.push({
        ...position,
        matcher,
        synchronous:
          hook.type === "command" && !hook.async && !hook.once && !hook.if && !hook.shell,
      });
    }
  }
  return result;
}

/** Read a single bounded scope and retain the commands and identity from the same snapshot. */
export function readGateSettingsForProof(path: string): ProofSettings | undefined {
  try {
    if (!lstatSync(path, { throwIfNoEntry: false })) return { witness: "missing", hooks: [] };
    const canonical = realpathSync(path);
    const stat = lstatSync(canonical, { bigint: true });
    const bytes = readRegularFileBytesIfPresent(canonical, MAX_PROOF_SETTINGS_BYTES, stat);
    if (!bytes || !isUtf8(bytes) || realpathSync(path) !== canonical) return undefined;
    const hooks = proofHooks(bytes.toString("utf8"));
    if (!hooks) return undefined;
    const digest = createHash("sha256").update(bytes).digest("hex");
    return {
      witness: JSON.stringify(
        [canonical, stat.dev, stat.ino, stat.mtimeNs, stat.ctimeNs, digest].map(String),
      ),
      hooks,
    };
  } catch {
    return undefined;
  }
}

export function settingsGateObservations(path: string, file?: string): GateCommandObservation[] {
  return gateCommandsIn(path)
    .filter(({ command }) =>
      GATE_SUBCOMMANDS.some((sub) => commandIncludesSubcommand(command, sub)),
    )
    .map(({ command, line }) => ({ command, file, line: file === undefined ? undefined : line }));
}

function relativeSettingsFile(cwd: string, path: string): string | undefined {
  const file = relative(cwd, path);
  const segments = file.split(sep);
  return isAbsolute(file) || segments[0] === ".." ? undefined : segments.join("/");
}

/** Read both files Claude Code merges into its project settings. */
export function preToolUseGateObservations(
  settingsPath: string,
  cwd: string,
): GateCommandObservation[] {
  return projectSettingsPaths(settingsPath).flatMap((path) =>
    settingsGateObservations(path, relativeSettingsFile(cwd, path)),
  );
}

type MatcherObservation = { group: PreToolUseGroup; file?: string; line?: number };

/** Bind each effective matcher key to its position in the same settings text. */
export function settingsMatcherObservations(path: string, file?: string): MatcherObservation[] {
  const text = readSettings(path);
  const groups = parseGroups<string>(text);
  if (!groups.length) return [];
  const lines = locateJsonPathLines(
    text,
    groups.map((_, index) => ["hooks", "PreToolUse", index, "matcher"]),
  );
  return groups.map((group, index) => ({
    group,
    file,
    line: file === undefined ? undefined : lines?.[index],
  }));
}

export function preToolUseMatcherObservations(
  settingsPath: string,
  cwd: string,
): MatcherObservation[] {
  return projectSettingsPaths(settingsPath).flatMap((path) =>
    settingsMatcherObservations(path, relativeSettingsFile(cwd, path)),
  );
}
