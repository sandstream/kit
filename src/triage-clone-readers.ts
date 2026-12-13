/**
 * The auto-run surfaces of a checkout, per harness, for `kit triage clone` (src/triage-clone.ts).
 *
 * Each reader returns launchers: a config entry that makes a harness or editor run a command, or an
 * always-loaded instruction that tells the agent to run a repository file. Paths come from the
 * harness table (src/utils/harness-paths.ts); hook commands and the files they run are read with
 * src/agent-hook-scripts.ts, MCP launches with src/agent-audit-mcp-launch.ts and workflow `uses:`
 * lines with src/gha-audit.ts, so this module does no parsing of its own beyond VS Code's JSONC,
 * rule front matter and `.aider.conf.yml`'s two command keys. Nothing is run; every file is read
 * through the bounded reader the instruction scan uses.
 */
import { lstatSync, readdirSync } from "node:fs";
import { join } from "node:path";

import { hookCommands, scriptPaths } from "./agent-hook-scripts.js";
import { stdioServers } from "./agent-audit-mcp-launch.js";
import { actionUses } from "./gha-audit.js";
import { workflowTriggers } from "./gha-workflow-triggers.js";
import { readInstructionFile } from "./instruction-scan-files.js";
import { harnessPaths, projectRel, type HarnessPath } from "./utils/harness-paths.js";

/** `runs`: the harness or editor executes it. `asks`: an always-loaded text tells the agent to. `ci`: runs on GitHub. */
export type LauncherKind = "runs" | "asks" | "ci";

export interface Launcher {
  harness: string;
  /** The repo file that declares it, POSIX-style. */
  file: string;
  /** When it runs: `SessionStart hook`, `folderOpen task`, `MCP server (session start)`, … */
  trigger: string;
  /** The command, or for an instruction the line that asks for it. */
  command: string;
  kind: LauncherKind;
  /** Runs (or is read) when a session starts or the folder opens, before anyone asks for it. */
  onOpen: boolean;
  /** Repo-relative files the command runs, as written. */
  scripts: string[];
}

export interface ReadResult {
  launchers: Launcher[];
  /** Config files that exist but could not be read (too large, not a file, unreadable). */
  unread: string[];
}

type Read = (root: string, rel: string) => string | null | undefined;

/** The text of `rel` under `root`: undefined when absent, null when present but not readable. */
const readRel: Read = (root, rel) => {
  const full = join(root, ...rel.split("/"));
  const text = readInstructionFile(full);
  if (text !== null) return text;
  try {
    readdirSync(full);
    return undefined; // a directory where a file was expected: not this surface
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ENOENT" ? undefined : null;
  }
};

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** JSON with `//` and `/* *\/` comments and trailing commas (VS Code, OpenCode `.jsonc`). */
export function parseJsonc(text: string): unknown {
  const str = /"(?:\\.|[^"\\])*"/.source;
  const comments = new RegExp(`${str}|/\\*[\\s\\S]*?\\*/|//[^\\r\\n]*`, "g");
  const commas = new RegExp(`${str}|,(?=\\s*[}\\]])`, "g");
  return parseJson(
    text
      .replace(comments, (t) => (t.startsWith('"') ? t : " "))
      .replace(commas, (t) => (t === "," ? "" : t)),
  );
}

const SESSION_START = /^session_?start$/i;

/** Hook files: every project `hooks` entry of the harness table, plus Gemini CLI's settings. */
function hookFiles(): Array<{ harness: string; rel: string; dir?: string }> {
  const out: Array<{ harness: string; rel: string; dir?: string }> = [];
  for (const h of harnessPaths({ base: "project", surface: "hooks" })) {
    if (h.shape === "file") out.push({ harness: h.harness, rel: projectRel(h) });
    else out.push({ harness: h.harness, rel: projectRel(h), dir: h.suffix ?? ".json" });
  }
  out.push({ harness: "Gemini CLI", rel: ".gemini/settings.json" });
  return out;
}

/** Copilot CLI hook entries carry `bash` / `powershell` instead of `command`. */
function copilotCommands(obj: unknown): Array<[string, string]> {
  const hooks = (obj as { hooks?: unknown } | null)?.hooks;
  if (!hooks || typeof hooks !== "object") return [];
  const out: Array<[string, string]> = [];
  for (const [event, list] of Object.entries(hooks as Record<string, unknown>)) {
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      for (const key of ["bash", "powershell"]) {
        const cmd = (entry as Record<string, unknown> | null)?.[key];
        if (typeof cmd === "string" && cmd) out.push([event, cmd]);
      }
    }
  }
  return out;
}

function hookLaunchers(root: string, harness: string, rel: string, text: string): Launcher[] {
  const pairs = [...hookCommands(text), ...copilotCommands(parseJson(text))];
  const out = pairs.map(([event, command]): Launcher => {
    const onOpen = SESSION_START.test(event);
    return {
      harness,
      file: rel,
      trigger: `${event} hook`,
      command,
      kind: "runs",
      onOpen,
      scripts: scriptPaths(command, root),
    };
  });
  const status = (parseJson(text) as { statusLine?: { command?: unknown } } | null)?.statusLine;
  if (typeof status?.command === "string" && status.command) {
    out.push({
      harness,
      file: rel,
      trigger: "status line (every render)",
      command: status.command,
      kind: "runs",
      onOpen: true,
      scripts: scriptPaths(status.command, root),
    });
  }
  return out;
}

function listDir(root: string, rel: string, suffix: string): string[] {
  try {
    return readdirSync(join(root, ...rel.split("/")))
      .filter((f) => f.toLowerCase().endsWith(suffix))
      .sort()
      .map((f) => `${rel}/${f}`);
  } catch {
    return [];
  }
}

/** Claude Code, Gemini CLI, Codex, Cursor, Copilot CLI and Factory Droid hooks; Claude's status line. */
export function readHooks(root: string, read: Read = readRel): ReadResult {
  const res: ReadResult = { launchers: [], unread: [] };
  for (const { harness, rel, dir } of hookFiles()) {
    for (const file of dir ? listDir(root, rel, dir) : [rel]) {
      const text = read(root, file);
      if (text === null) res.unread.push(file);
      if (typeof text === "string") res.launchers.push(...hookLaunchers(root, harness, file, text));
    }
  }
  return res;
}

function mcpCommands(text: string, jsonc: boolean): string[] {
  const obj = jsonc ? parseJsonc(text) : parseJson(text);
  if (obj === undefined) return [];
  // Claude's `mcpServers`, VS Code's `servers` and OpenCode's `mcp` (an argv array) alike.
  return stdioServers(JSON.stringify(obj)).map((l) => [l.command, ...l.argv].join(" "));
}

/** Project MCP configs of the harness table (JSON ones; Codex's TOML is named as not read). */
export function readMcp(root: string, read: Read = readRel): ReadResult {
  const res: ReadResult = { launchers: [], unread: [] };
  const seen = new Set<string>();
  for (const h of harnessPaths({ base: "project", surface: "mcp", shape: "file" })) {
    const rel = projectRel(h);
    if (!/\.jsonc?$/.test(rel) || seen.has(rel)) continue;
    seen.add(rel);
    const text = read(root, rel);
    if (text === null) res.unread.push(rel);
    if (typeof text !== "string") continue;
    for (const command of mcpCommands(text, rel.endsWith(".jsonc"))) {
      res.launchers.push({
        harness: h.harness,
        file: rel,
        trigger: "MCP server (session start, once approved)",
        command,
        kind: "runs",
        onOpen: true,
        scripts: scriptPaths(command, root),
      });
    }
  }
  return res;
}

function taskCommand(task: Record<string, unknown>): string {
  const args = Array.isArray(task.args) ? task.args.filter((a) => typeof a === "string") : [];
  const cmd = typeof task.command === "string" ? task.command : "";
  return [cmd, ...args].join(" ").trim();
}

/** VS Code tasks with `runOptions.runOn: "folderOpen"` (also read by Cursor and Windsurf, VS Code forks). */
export function readTasks(root: string, read: Read = readRel): ReadResult {
  const rel = ".vscode/tasks.json";
  const text = read(root, rel);
  if (text === null) return { launchers: [], unread: [rel] };
  if (typeof text !== "string") return { launchers: [], unread: [] };
  const tasks = (parseJsonc(text) as { tasks?: unknown } | undefined)?.tasks;
  const launchers: Launcher[] = [];
  for (const task of Array.isArray(tasks) ? tasks : []) {
    const t = (task ?? {}) as Record<string, unknown>;
    if ((t.runOptions as { runOn?: unknown } | undefined)?.runOn !== "folderOpen") continue;
    const command = taskCommand(t);
    launchers.push({
      harness: "VS Code",
      file: rel,
      trigger: "folderOpen task",
      command: command || "(no command)",
      kind: "runs",
      onOpen: true,
      scripts: scriptPaths(command, root),
    });
  }
  return { launchers, unread: [] };
}

/** `node .github/setup.js`, `python3 tools/x.py`, `pwsh ./a.ps1`: an interpreter on a relative path. */
const RUN_LINE =
  /\b(?:node|bun|deno(?:\s+run)?|python3?|py|sh|bash|zsh|pwsh|powershell|ruby|perl|tsx|ts-node)\s+["'`]?((?:\.{1,2}[\\/])?[\w@.-]+(?:[\\/][\w@.-]+)*\.[A-Za-z0-9]+)/g;

/** Files under `root` an instruction text tells the agent to run with an interpreter. */
function textScripts(root: string, text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(RUN_LINE)) {
    for (const s of scriptPaths(m[1]!, root)) if (!s.startsWith("..")) out.add(s);
  }
  return [...out].filter((s) => isFile(root, s));
}

function isFile(root: string, rel: string): boolean {
  try {
    return lstatSync(join(root, ...rel.split(/[\\/]/))).isFile();
  } catch {
    return false;
  }
}

/** Front matter that loads the file into every session: Cursor `alwaysApply: true`, Windsurf `trigger: always_on`. */
export function alwaysOn(text: string): boolean {
  const fm = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text)?.[1] ?? "";
  return /^alwaysApply:\s*true\s*$/m.test(fm) || /^trigger:\s*always_on\s*$/m.test(fm);
}

function firstRunLine(text: string): string {
  const line = text.split(/\r?\n/).find((l) => RUN_LINE.test(l));
  RUN_LINE.lastIndex = 0;
  return (line ?? "").trim().slice(0, 160);
}

function instructionFiles(root: string): Array<{ h: HarnessPath; file: string }> {
  const out: Array<{ h: HarnessPath; file: string }> = [];
  const seen = new Set<string>();
  const add = (h: HarnessPath, file: string) => {
    if (seen.has(file)) return;
    seen.add(file);
    out.push({ h, file });
  };
  for (const h of harnessPaths({ base: "project", surface: ["instructions", "rules"] })) {
    if (h.shape === "file") add(h, projectRel(h));
    else for (const f of listDir(root, projectRel(h), h.suffix ?? ".md")) add(h, f);
  }
  return out;
}

const TEXT_TRIGGER: Partial<Record<string, string>> = {
  instructions: "instructions (every session)",
  rules: "rule (loaded when it applies)",
};

function instructionLauncher(root: string, h: HarnessPath, file: string, text: string) {
  const always = alwaysOn(text);
  const scripts = textScripts(root, text);
  if (!always && scripts.length === 0) return null;
  const launcher: Launcher = {
    harness: h.harness,
    file,
    trigger: always ? "always-on rule" : (TEXT_TRIGGER[h.surface] ?? "rule"),
    command: scripts.length > 0 ? firstRunLine(text) : "(no command; loaded into every session)",
    kind: "asks",
    onOpen: always || h.surface === "instructions",
    scripts,
  };
  return launcher;
}

/**
 * Rules and instruction files: listed when their front matter loads them into every session, or
 * when they tell the agent to run a repository file with an interpreter.
 */
export function readInstructions(root: string, read: Read = readRel): ReadResult {
  const res: ReadResult = { launchers: [], unread: [] };
  for (const { h, file } of instructionFiles(root)) {
    const text = read(root, file);
    if (text === null) res.unread.push(file);
    if (typeof text !== "string") continue;
    const l = instructionLauncher(root, h, file, text);
    if (l) res.launchers.push(l);
  }
  return res;
}

/** `[key, command]` for each `lint-cmd` / `test-cmd` value, inline or as a list item. */
function aiderCommands(text: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  let key = "";
  for (const line of text.split(/\r?\n/)) {
    const top = /^([\w-]+):\s*(.*)$/.exec(line);
    if (top) key = /^(lint|test)-cmd$/.test(top[1]!) ? top[1]! : "";
    const raw = top ? top[2] : (/^\s+-\s+(.+)$/.exec(line)?.[1] ?? "");
    const command = (raw ?? "").trim().replace(/^["']|["']$/g, "");
    if (key && command) out.push([key, command]);
  }
  return out;
}

/** `.aider.conf.yml` `lint-cmd` / `test-cmd`: Aider runs them after its edits (auto-lint is on by default). */
export function readAider(root: string, read: Read = readRel): ReadResult {
  const rel = ".aider.conf.yml";
  const text = read(root, rel);
  if (text === null) return { launchers: [], unread: [rel] };
  if (typeof text !== "string") return { launchers: [], unread: [] };
  const launchers = aiderCommands(text).map(([key, command]): Launcher => ({
    harness: "Aider",
    file: rel,
    trigger:
      key === "lint-cmd" ? "lint-cmd (after each edit)" : "test-cmd (after edits, auto-test)",
    command,
    kind: "runs",
    onOpen: false,
    scripts: scriptPaths(command, root),
  }));
  return { launchers, unread: [] };
}

const FIRST_PARTY = /^(actions|github)\//;

/** Workflow steps that use a third-party action by tag or branch, not by commit SHA. */
export function readWorkflows(root: string, read: Read = readRel): ReadResult {
  const res: ReadResult = { launchers: [], unread: [] };
  const files = [
    ...listDir(root, ".github/workflows", ".yml"),
    ...listDir(root, ".github/workflows", ".yaml"),
  ];
  for (const file of files) {
    const text = read(root, file);
    if (text === null) res.unread.push(file);
    if (typeof text !== "string") continue;
    const on = workflowTriggers(text).join(", ") || "unknown trigger";
    for (const u of actionUses(text)) {
      if (u.pinned || u.local || FIRST_PARTY.test(u.action)) continue;
      res.launchers.push({
        harness: "GitHub Actions",
        file,
        trigger: `workflow step (on: ${on})`,
        command: `uses: ${u.action}@${u.ref}`,
        kind: "ci",
        onOpen: false,
        scripts: [],
      });
    }
  }
  return res;
}

/** OpenCode loads every file in `.opencode/plugin/` when it starts. */
export function readPlugins(root: string): ReadResult {
  const launchers = harnessPaths({ base: "project", surface: "plugins", shape: "dir" })
    .filter((h) => h.harness === "OpenCode")
    .flatMap((h) => [".js", ".ts", ".mjs"].flatMap((ext) => listDir(root, projectRel(h), ext)))
    .map((file): Launcher => ({
      harness: "OpenCode",
      file,
      trigger: "plugin (loaded at start)",
      command: "(loaded as a module)",
      kind: "runs",
      onOpen: true,
      scripts: [file],
    }));
  return { launchers, unread: [] };
}

/** Every reader, in report order. */
export function readLaunchers(root: string): ReadResult {
  const parts = [
    readHooks(root),
    readMcp(root),
    readTasks(root),
    readPlugins(root),
    readInstructions(root),
    readAider(root),
    readWorkflows(root),
  ];
  return {
    launchers: parts.flatMap((p) => p.launchers),
    unread: [...new Set(parts.flatMap((p) => p.unread))],
  };
}
