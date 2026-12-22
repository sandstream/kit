/**
 * `kit agent-config --user`: the PreToolUse gates (`gate-bash`, `gate-env`) in the user-level
 * `~/.claude/settings.json`, which Claude Code applies in every project on the machine. A clone,
 * a new worktree or a repo kit never set up is gated from the first tool call.
 *
 * With `--broker-gate`, `gate-egress` too, on the project's matcher (`Bash|PowerShell|WebFetch`),
 * as Codex's user config gets it (src/agent-config-user-codex.ts). It stays opt-in: a user-level
 * egress gate runs in every project and denies every network target it reads where no signed
 * `[scope].egress` is verified. `gate-fs` is not written at user level. kit's gate-egress already in
 * the file is refreshed (command and matcher) on any `--user` run, as Codex's is.
 *
 * The same file gets the secret-read floor the project writer puts in `.claude/settings.json`: the
 * nine `Read(...)` deny rules (`KIT_READ_DENY_RULES`) and, off native Windows, the credential paths
 * in `sandbox.filesystem.denyRead`. kit-research `rules-that-never-load-vs-kit` (D2) measured that a
 * project kit never configured got none of them. Claude Code merges list settings across scopes
 * (code.claude.com/docs/en/settings, "Lists merge instead of overriding"), so these add to a
 * project's own rules. kit does not set `sandbox.enabled` at user level: that would sandbox every
 * shell command in every project, which is the user's call. The denyRead applies wherever a sandbox
 * is on.
 *
 * It reuses the project installers in `agent-config.ts`, pointed at the home directory, so the
 * hook entries, the fail-closed `onFailure: "block"` and the refresh of a stale command are the
 * same. Two things differ, because the user file holds settings for every project:
 *   - an existing file that is not a JSON object, or whose `hooks` cannot take a PreToolUse entry,
 *     is refused instead of being replaced by a fresh one, so no key is dropped;
 *   - the file as it was is copied to `settings.json.bak` before kit writes it (as
 *     `kit memory install` does for the same file).
 * The home directory comes from `os.homedir()`: HOME on POSIX, USERPROFILE on Windows. When
 * `CLAUDE_CONFIG_DIR` is set (the `env` option; the command passes the process environment), Claude
 * Code reads its user settings from `$CLAUDE_CONFIG_DIR/settings.json` and never from
 * `~/.claude/settings.json`, so the gates go there (src/claude-config-home.ts). kit-research
 * `turnstone-vs-kit` measured a launcher that sets it per chat; gates in `~/.claude` did not load.
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  installEgressGate,
  installEnvWriteGate,
  installInstallGate,
  type ClaudeSettingsTarget,
  type HookInstallResult,
} from "./agent-config.js";
import {
  KIT_READ_DENY_RULES,
  addCredentialDenyRead,
  mergeDenyRules,
} from "./agent-config-strict.js";
import { gateSettingsFile } from "./gate-settings.js";
import { userGateCommands, userSettingsPath } from "./gate-liveness-user.js";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { claudeConfigHome, sameDirectory, type HarnessEnv } from "./claude-config-home.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

export interface UserGatesResult {
  /** Absolute path of the user-level settings file. */
  file: string;
  /** Set when `CLAUDE_CONFIG_DIR` chose the file's directory instead of `~/.claude`. */
  configDir?: { variable: "CLAUDE_CONFIG_DIR"; dir: string };
  action: "created" | "updated" | "unchanged" | "skipped" | "failed";
  detail?: string;
  /** Where the file as it was is kept, when kit copied it. */
  backup?: string;
  gates: { gate: "gate-bash" | "gate-env" | "gate-egress"; result: HookInstallResult }[];
  /** The secret-read floor, once the file could be merged into. */
  floor?: UserReadFloor;
}

/** What the secret-read floor added to the user file. */
export interface UserReadFloor {
  addedDeny: string[];
  addedDenyRead: string[];
  /** Claude Code's sandbox does not run on native Windows, so no denyRead is written there. */
  denyRead: "written" | "skipped-win32";
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** The keys kit merges into, each with the shape it must already have when present. */
const SHAPES: { path: string[]; array: boolean }[] = [
  { path: ["hooks"], array: false },
  { path: ["hooks", "PreToolUse"], array: true },
  { path: ["permissions"], array: false },
  { path: ["permissions", "deny"], array: true },
  { path: ["sandbox"], array: false },
  { path: ["sandbox", "filesystem"], array: false },
  { path: ["sandbox", "filesystem", "denyRead"], array: true },
];

function valueAt(doc: unknown, path: string[]): unknown {
  let v = doc;
  for (const key of path) v = isObject(v) ? v[key] : undefined;
  return v;
}

/** Why the existing file cannot be merged into, or null when it can (or does not exist). */
function refusal(path: string): string | null {
  if (!existsSync(path)) return null;
  let doc: unknown;
  try {
    doc = JSON.parse(readFileSync(path, "utf-8"));
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    return `${path} is not valid JSON (${why}); refusing to overwrite it, which would drop your other settings. Fix or move it, then re-run`;
  }
  if (!isObject(doc)) return `${path} is not a JSON object; refusing to overwrite it`;
  for (const { path: keys, array } of SHAPES) {
    const v = valueAt(doc, keys);
    if (v === undefined || (array ? Array.isArray(v) : isObject(v))) continue;
    return `${path}: "${keys.join(".")}" is not an ${array ? "array" : "object"}`;
  }
  return null;
}

interface FloorSettings {
  permissions?: { deny?: string[] };
  sandbox?: { filesystem?: { denyRead?: string[] } };
}

/** Merge the Read deny rules and (off native Windows) the credential denyRead into `file`. */
function writeReadFloor(file: string, platform: NodeJS.Platform): UserReadFloor {
  const text = textOf(file); // one read: the gates may have just created the file
  const doc = (text === null ? {} : JSON.parse(text)) as FloorSettings;
  const merged = mergeDenyRules(((doc.permissions ??= {}).deny ??= []), KIT_READ_DENY_RULES);
  const win = platform === "win32";
  const addedDenyRead = win ? [] : addCredentialDenyRead((doc.sandbox ??= {}));
  if (merged.added.length > 0 || merged.moved || addedDenyRead.length > 0) {
    writeFileSync(file, JSON.stringify(doc, null, 2) + "\n", "utf-8");
  }
  return { addedDeny: merged.added, addedDenyRead, denyRead: win ? "skipped-win32" : "written" };
}

function textOf(path: string): string | null {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

function overall(before: string | null, after: string | null, gates: UserGatesResult["gates"]) {
  const failed = gates.find((g) => g.result.action === "failed" || g.result.action === "skipped");
  if (failed)
    return { action: "failed" as const, detail: `${failed.gate}: ${failed.result.detail}` };
  if (before === null) return { action: "created" as const };
  return { action: before === after ? ("unchanged" as const) : ("updated" as const) };
}

/** What `installUserGates` writes besides gate-bash, gate-env and the floor. */
export interface UserGatesOptions {
  /** `--broker-gate`: also write kit's gate-egress hook. */
  egress?: boolean;
  /** The environment whose `CLAUDE_CONFIG_DIR` names the user folder; none applies when omitted. */
  env?: HarnessEnv;
}

/**
 * Why the user file cannot take the gates because git tracks it, or null. In `~/.claude` the
 * installers would pick `settings.local.json` (a dotfiles repo in the home directory), which Claude
 * Code does not read at user level; in a `CLAUDE_CONFIG_DIR` the same holds for a tracked file.
 */
async function trackedRefusal(home: string, file: string, custom: boolean): Promise<string | null> {
  const tracked = custom
    ? (
        await execFileNoThrow("git", ["ls-files", "--error-unmatch", "--", "settings.json"], {
          cwd: dirname(file),
          timeout: 5_000,
        })
      ).ok
    : resolve(home, await gateSettingsFile(home)) !== file;
  return tracked
    ? `${file} is tracked by git, so the gates would go to settings.local.json, which Claude Code does not read at user level`
    : null;
}

/**
 * Write `gate-bash`, `gate-env` and the secret-read floor into the user-level settings file
 * (`<home>/.claude/settings.json`, or `$CLAUDE_CONFIG_DIR/settings.json` when `opts.env` sets it),
 * merging into what is there; `gate-egress` too when asked, or when kit's is already there.
 */
export async function installUserGates(
  home: string = homedir(),
  platform: NodeJS.Platform = process.platform,
  opts: UserGatesOptions = {},
): Promise<UserGatesResult> {
  const env = opts.env ?? {};
  const where = claudeConfigHome(home, env);
  const file = resolve(userSettingsPath(home, env));
  const moved = where.fromEnv && !sameDirectory(where.dir, join(home, ".claude"));
  const head = {
    file,
    ...(moved && { configDir: { variable: "CLAUDE_CONFIG_DIR" as const, dir: where.dir } }),
  };
  if (isReadOnlyMode()) return { ...head, action: "skipped", detail: "read-only mode", gates: [] };
  const refused = refusal(file) ?? (await trackedRefusal(home, file, where.fromEnv));
  if (refused) return { ...head, action: "failed", detail: refused, gates: [] };
  const result = await writeUserGates(home, file, platform, opts.egress === true, env);
  return { ...head, ...result };
}

/** The writes of `installUserGates`, once the file is known to take them. */
async function writeUserGates(
  home: string,
  file: string,
  platform: NodeJS.Platform,
  askedEgress: boolean,
  env: HarnessEnv,
): Promise<Omit<UserGatesResult, "file">> {
  const before = textOf(file);
  const egress =
    askedEgress ||
    userGateCommands(home, env).some((cmd) => commandIncludesSubcommand(cmd, "gate-egress"));
  let backup: string | undefined;
  if (before !== null) {
    backup = `${file}.bak`;
    copyFileSync(file, backup);
  }
  mkdirSync(dirname(file), { recursive: true });
  // In ~/.claude the installers resolve the file from the home directory as before; a config
  // home elsewhere is named outright.
  const target: ClaudeSettingsTarget | undefined =
    file === resolve(home, ".claude", "settings.json") ? undefined : { file, path: file };
  // The installers mark `<cwd>/.claude` as gated; with a config home elsewhere, ~/.claude is not.
  const cwd = target ? dirname(file) : home;
  const gates: UserGatesResult["gates"] = [
    { gate: "gate-bash", result: await installInstallGate(cwd, target) },
    { gate: "gate-env", result: await installEnvWriteGate(cwd, target) },
  ];
  if (egress) gates.push({ gate: "gate-egress", result: await installEgressGate(cwd, target) });
  let floor: UserReadFloor;
  try {
    floor = writeReadFloor(file, platform);
  } catch (err) {
    const detail = `deny rules: ${err instanceof Error ? err.message : String(err)}`;
    return { action: "failed", detail, backup, gates };
  }
  return { ...overall(before, textOf(file), gates), backup, gates, floor };
}

const DENYREAD_LINES: Record<UserReadFloor["denyRead"], (added: number) => string> = {
  written: (n) =>
    n > 0
      ? `${n} credential dir(s) added; it applies wherever the sandbox is on (kit does not turn it on at user level)`
      : "already present",
  "skipped-win32": () => "not written: Claude Code's sandbox does not run on native Windows",
};

function floorLines(f: UserReadFloor): string[] {
  const deny =
    f.addedDeny.length > 0
      ? `${f.addedDeny.length} added (credential dirs, .env*, .env.example carved out)`
      : "already present";
  return [
    `  Read deny rules: ${deny}`,
    `  sandbox.filesystem.denyRead: ${DENYREAD_LINES[f.denyRead](f.addedDenyRead.length)}`,
  ];
}

/**
 * What each harness gets at user level from `kit agent-config --user`, and the ones that get
 * nothing there: their gates are written per project only.
 */
export function userFloorCoverage(): string[] {
  return [
    `Claude Code: gate-bash, gate-mcp, gate-env, ${KIT_READ_DENY_RULES.length} Read deny rules, sandbox denyRead, and gate-egress with --broker-gate (~/.claude/settings.json; no gate-fs)`,
    "Codex: gate-bash, gate-mcp, and gate-egress with --broker-gate, once trusted in /hooks (no gate-env: apply_patch sends patch text, not a file write; no read deny rule)",
    "No user-level floor (run `kit agent-config` in each project): Amazon Q, Kiro, Factory Droid, Augment, Antigravity, Gemini CLI, Cursor, OpenCode, Cline, Aider (no pre-tool hook at all)",
  ];
}

/** Lines that say what `installUserGates` did, for the command to print. */
export function describeUserGates(r: UserGatesResult): string[] {
  const lines = [`${r.file}: ${r.action}${r.detail ? ` (${r.detail})` : ""}`];
  if (r.configDir) {
    lines.push(
      `  written to ${r.configDir.dir} because ${r.configDir.variable} is set: Claude Code started with this environment reads its user settings there, not from ~/.claude`,
    );
  }
  for (const { gate, result } of r.gates) {
    lines.push(`  ${gate}: ${result.action}${result.detail ? ` (${result.detail})` : ""}`);
  }
  if (
    r.action !== "failed" &&
    r.action !== "skipped" &&
    !r.gates.some((g) => g.gate === "gate-egress")
  ) {
    lines.push("  gate-egress: not written (opt in with --broker-gate)");
  }
  if (r.floor) lines.push(...floorLines(r.floor));
  if (r.backup) lines.push(`the file as it was: ${r.backup}`);
  if (r.action !== "failed" && r.action !== "skipped") {
    const what = r.floor ? "these gates and deny rules" : "these gates";
    const where = r.configDir
      ? `started with ${r.configDir.variable}=${r.configDir.dir}`
      : "on this machine";
    lines.push(`Claude Code now runs ${what} in every project ${where}.`);
  }
  return lines;
}
