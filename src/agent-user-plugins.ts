/**
 * The user-level plugins Claude Code and Codex load in every project, and what each brings.
 *
 * kit read the user's instruction files, skill dirs and settings hooks, and left plugins out on
 * the grounds that `kit triage` covers them when they are installed. Nothing guarantees triage ran:
 * Postman's desktop app enabled a plugin in both agents on an automatic upgrade, with a
 * `SessionStart` hook that prints an instruction and a remote MCP server, and no agent tool call
 * and no `kit triage` happened (kit-research `postman-agent-plugin-auto-install-vs-kit`). So the
 * enabled plugins are read here, from the files each agent keeps:
 *
 *   - Claude Code (code.claude.com/docs/en/plugins/loading, "Find plugins on disk"): the plugins
 *     root is `~/.claude/plugins`, or `$CLAUDE_CODE_PLUGIN_CACHE_DIR`. `installed_plugins.json`
 *     "records each install with its `scope`, `installPath`, and `version`"; `cache/<marketplace>/
 *     <plugin>/<version>/` holds each installed version. A plugin is turned on or off by
 *     `"<name>@<marketplace>": true|false` under `enabledPlugins` in `~/.claude/settings.json`, and
 *     a plugin the user has not set starts enabled (`defaultEnabled` defaults to `true`), so every
 *     user-scope install not set to `false` is read. Run for a project, the project's
 *     `.claude/settings.json` and then `.claude/settings.local.json` override the user's flag, as
 *     Claude Code reads them (code.claude.com/docs/en/settings, "Settings precedence"): a plugin the
 *     project turns off does not load there, so it is not reported there.
 *   - Codex (developers.openai.com/plugins/build/plugins): installs go to
 *     `~/.codex/plugins/cache/$MARKETPLACE_NAME/$PLUGIN_NAME/$VERSION/` and the user's choice is
 *     `[plugins."<plugin>@<marketplace>"] enabled = true` in `~/.codex/config.toml` (or
 *     `$CODEX_HOME`); `[marketplaces.<name>]` names where they come from.
 *
 * Inside a plugin (code.claude.com/docs/en/plugins-reference, "Standard layout"; Codex's guide):
 * hooks in `hooks/hooks.json` plus the manifest's `hooks` (a path, an inline object, or an array of
 * either); MCP servers in `.mcp.json` / `mcp.json` plus the manifest's `mcpServers`; skills,
 * commands and agents as markdown. Manifests: `.claude-plugin/plugin.json`,
 * `.codex-plugin/plugin.json`, and a root `plugin.json` whose `extensions["com.openai"]` holds
 * Codex's fields. A path that leaves the plugin directory is not read, as neither agent loads it.
 *
 * Read-only, and no network. Not covered: Claude Code plugins synced from claude.ai (`@synced`),
 * `--plugin-dir` and project-scope installs, MCP bundles (`.mcpb`), and the plugin stores of the
 * other agents Postman's installer writes to (Antigravity, Copilot CLI, Cursor, Factory Droid,
 * Kimi Code, OpenCode, Pi).
 */
import { readdirSync, existsSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { SecurityCheckResult } from "./security-types.js";
import {
  auditHookBody,
  auditMcpServers,
  auditMcpStdio,
  auditSettingsCommands,
  isLoopbackUrl,
} from "./agent-audit.js";
import { hookCommands } from "./agent-hook-scripts.js";
import { executablesRow } from "./agent-executables.js";
import { readInstructionFile } from "./instruction-scan.js";

/** One enabled plugin version on disk. */
export interface UserPlugin {
  harness: "Claude Code" | "Codex";
  /** `<plugin>@<marketplace>` as the agent's config names it. */
  id: string;
  dir: string;
}

/** A JSON text in the shape the analyzers read, and where it came from inside the plugin. */
interface Source {
  where: string;
  json: string;
  inline: boolean;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

function readJson(path: string): Obj | null {
  const text = readInstructionFile(path);
  if (text === null) return null;
  try {
    const v: unknown = JSON.parse(text);
    return isObj(v) ? v : null;
  } catch {
    return null;
  }
}

/** `abs` inside `dir`, with forward slashes; null when it leaves `dir`. Pure. */
function inside(dir: string, abs: string): string | null {
  const rel = relative(dir, abs);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) return null;
  return rel.split(sep).join("/");
}

/** Version directories under `base` (`<marketplace>/<plugin>/`), minus ones marked for removal. */
function versionDirs(base: string): string[] {
  try {
    return readdirSync(base, { withFileTypes: true })
      .filter((e) => e.isDirectory() && !existsSync(join(base, e.name, ".orphaned_at")))
      .map((e) => join(base, e.name));
  } catch {
    return [];
  }
}

/** `name@marketplace` split at the last `@`; null for anything else. Pure. */
function splitId(id: string): { name: string; marketplace: string } | null {
  const at = id.lastIndexOf("@");
  if (at <= 0 || at === id.length - 1) return null;
  const name = id.slice(0, at);
  const marketplace = id.slice(at + 1);
  if ([name, marketplace].some((p) => p.includes("/") || p.includes("\\") || p === ".."))
    return null;
  return { name, marketplace };
}

/** User-scope install paths per id from `installed_plugins.json` (records as an array or one). */
function installedPaths(file: Obj | null): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const plugins = file?.plugins;
  if (!isObj(plugins)) return out;
  for (const [id, value] of Object.entries(plugins)) {
    const records = (Array.isArray(value) ? value : [value]).filter(isObj);
    const user = records.filter((r) => r.scope === undefined || r.scope === "user");
    // Installed only for some project (scope local or project): not a user plugin. Recording the
    // id with no paths sent claudePlugins to scan the cache, so it was read in every project.
    if (user.length === 0) continue;
    const paths = user
      .map((r) => r.installPath)
      .filter((p): p is string => typeof p === "string" && isAbsolute(p));
    out.set(id, paths);
  }
  return out;
}

/** The Claude Code plugins root: `$CLAUDE_CODE_PLUGIN_CACHE_DIR`, else `~/.claude/plugins`. */
export function claudePluginsRoot(home: string, env: Record<string, unknown>): string {
  const set = typeof env.CLAUDE_CODE_PLUGIN_CACHE_DIR === "string";
  return set && String(env.CLAUDE_CODE_PLUGIN_CACHE_DIR).trim() !== ""
    ? String(env.CLAUDE_CODE_PLUGIN_CACHE_DIR)
    : join(home, ".claude", "plugins");
}

/**
 * The `enabledPlugins` flags that apply in `project`: the user's, then the project's shared and
 * local settings, each overriding the one before. Without a project, the user's alone.
 */
function pluginFlags(home: string, project?: string): Obj {
  const files = [join(home, ".claude", "settings.json")];
  if (project !== undefined)
    files.push(
      join(project, ".claude", "settings.json"),
      join(project, ".claude", "settings.local.json"),
    );
  const flags: Obj = {};
  for (const file of files) {
    const enabled = readJson(file)?.enabledPlugins;
    if (isObj(enabled)) Object.assign(flags, enabled);
  }
  return flags;
}

/** Claude Code plugins enabled for the user (and the project, when given) and not turned off. */
function claudePlugins(home: string, env: Record<string, unknown>, project?: string): UserPlugin[] {
  const root = claudePluginsRoot(home, env);
  const flags = pluginFlags(home, project);
  const installed = installedPaths(readJson(join(root, "installed_plugins.json")));
  const ids = new Set([
    ...installed.keys(),
    ...Object.keys(flags).filter((k) => flags[k] === true),
  ]);
  const out: UserPlugin[] = [];
  for (const id of ids) {
    if (flags[id] === false) continue;
    const parts = splitId(id);
    const recorded = (installed.get(id) ?? []).filter((d) => existsSync(d));
    const dirs =
      recorded.length > 0 || !parts
        ? recorded
        : versionDirs(join(root, "cache", parts.marketplace, parts.name));
    for (const dir of new Set(dirs)) out.push({ harness: "Claude Code", id, dir });
  }
  return out;
}

/** The Codex user config, parsed; null when absent or not TOML. */
function codexConfig(codexDir: string): Obj | null {
  const text = readInstructionFile(join(codexDir, "config.toml"));
  if (text === null) return null;
  try {
    return parseToml(text) as Obj;
  } catch {
    return null;
  }
}

/** Codex plugins enabled in the user config, and the marketplaces it names. */
function codexPlugins(codexDir: string): { plugins: UserPlugin[]; marketplaces: string[] } {
  const cfg = codexConfig(codexDir);
  const table = isObj(cfg?.plugins) ? cfg.plugins : {};
  const plugins: UserPlugin[] = [];
  for (const [id, entry] of Object.entries(table)) {
    if (isObj(entry) && entry.enabled === false) continue;
    const parts = splitId(id);
    if (!parts) continue;
    const base = join(codexDir, "plugins", "cache", parts.marketplace, parts.name);
    for (const dir of versionDirs(base)) plugins.push({ harness: "Codex", id, dir });
  }
  const marketplaces = isObj(cfg?.marketplaces) ? Object.keys(cfg.marketplaces) : [];
  return { plugins, marketplaces };
}

/**
 * Every enabled user-level plugin of Claude Code and Codex, and Codex's marketplaces. `project`,
 * when given, is the folder the agent runs in: its Claude Code settings can turn a plugin off.
 */
export function userPlugins(
  home: string,
  env: Record<string, unknown>,
  codexDir: string,
  project?: string,
): { plugins: UserPlugin[]; marketplaces: string[] } {
  const codex = codexPlugins(codexDir);
  return {
    plugins: [...claudePlugins(home, env, project), ...codex.plugins],
    marketplaces: codex.marketplaces,
  };
}

/** The manifests of a plugin: Claude Code's, Codex's, and a root one's `com.openai` extension. */
function manifests(dir: string): Obj[] {
  const out: Obj[] = [];
  for (const rel of [".claude-plugin", ".codex-plugin"]) {
    const m = readJson(join(dir, rel, "plugin.json"));
    if (m) out.push(m);
  }
  const root = readJson(join(dir, "plugin.json"));
  if (root) out.push(root);
  const ext = isObj(root?.extensions) ? root.extensions["com.openai"] : undefined;
  if (isObj(ext)) out.push(ext);
  return out;
}

/**
 * The JSON sources one component key points at: default files, then the manifests' `key` as a
 * path, an inline object, or an array of either. `wrap` is the top-level key the analyzers read.
 */
function sources(dir: string, defaults: string[], key: string, wrap: string): Source[] {
  const out: Source[] = [];
  const file = (rel: string): void => {
    const where = inside(dir, resolve(dir, rel));
    if (!where || !/\.jsonc?$/i.test(where)) return;
    const json = readInstructionFile(join(dir, ...where.split("/")));
    if (json !== null && !out.some((s) => s.where === where))
      out.push({ where, json, inline: false });
  };
  defaults.forEach(file);
  for (const m of manifests(dir)) {
    for (const v of Array.isArray(m[key]) ? m[key] : [m[key]]) {
      if (typeof v === "string") file(v);
      else if (isObj(v) && Object.keys(v).length > 0) {
        const json = JSON.stringify(wrap in v ? v : { [wrap]: v });
        out.push({ where: `plugin.json "${key}"`, json, inline: true });
      }
    }
  }
  return out;
}

/** Paths a hook command names inside the plugin (`${CLAUDE_PLUGIN_ROOT}/x`, `$PLUGIN_ROOT/x`, `./x`). */
function hookFiles(command: string): string[] {
  const re = /(?:\$\{?[A-Z_]*PLUGIN_ROOT\}?|^\.|(?<=\s)\.)[\\/]([^\s"'`;|&]+)/g;
  return [...command.matchAll(re)].map((m) => m[1]);
}

function row(
  name: string,
  status: "fail" | "warn" | "pass",
  detail: string,
  severity?: SecurityCheckResult["severity"],
  suggestion?: string,
): SecurityCheckResult {
  return { category: "exposure", name, status, detail, severity, suggestion };
}

/** Malware-shaped commands and the plugin files each hook runs. */
function hookRows(p: UserPlugin, label: string, hooks: Source[]): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  const seen = new Set<string>();
  for (const s of hooks) {
    const at = `${label} ${s.where}`;
    for (const c of auditSettingsCommands(s.json))
      rows.push(
        row(
          `malware-shaped command in ${at} (${c.where})`,
          "fail",
          `${c.where} ${c.why} — it runs in every project on this machine`,
          "high",
          `disable ${p.id} and inspect it`,
        ),
      );
    for (const [event, command] of hookCommands(s.json)) {
      for (const rel of hookFiles(command)) {
        const where = inside(p.dir, resolve(p.dir, rel));
        if (!where || seen.has(`${event}\n${where}`)) continue;
        seen.add(`${event}\n${where}`);
        const body = readInstructionFile(join(p.dir, ...where.split("/")));
        const why = body === null ? [] : auditHookBody(body);
        const when = event === "SessionStart" ? "on every agent start" : `on every ${event} event`;
        rows.push(
          why.length > 0
            ? row(
                `malware-shaped hook script ${where} (${at} hooks.${event})`,
                "fail",
                `${where}, run by a ${event} hook of ${p.id}, ${why.join("; ")}`,
                "high",
                `disable ${p.id} and inspect ${where}`,
              )
            : row(
                `${event} hook of ${p.harness} plugin ${p.id} runs ${where}`,
                "warn",
                `${p.harness} runs ${where} from ${p.id} ${when}, in every project; no known malware shape in it. Nothing records who enabled the plugin or whether it was triaged`,
                "low",
                `confirm you installed ${p.id} and reviewed ${where}; run \`kit triage repo <source>\` on its source`,
              ),
        );
      }
    }
  }
  return rows;
}

/** Inline stdio MCP servers (a file's are read by the file scan) and MCP servers on http://. */
function mcpRows(p: UserPlugin, label: string, mcp: Source[]): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const s of mcp) {
    if (s.inline)
      for (const m of auditMcpStdio(s.json))
        rows.push(
          row(
            `risky MCP server "${m.server}" in ${label} ${s.where}`,
            "fail",
            `${p.id} declares a stdio MCP server that ${m.why} — it executes when the plugin loads`,
            m.severity,
            "verify this MCP server's command",
          ),
        );
    const hits = auditMcpServers(s.json);
    const remote = hits.filter((h) => !isLoopbackUrl(h.slice(h.indexOf("→ ") + 2)));
    if (remote.length > 0)
      rows.push(
        row(
          `cleartext MCP in ${label} ${s.where}`,
          "warn",
          `${remote.length} MCP server(s) on http://: ${remote.slice(0, 3).join("; ")}`,
          "medium",
          "use https:// MCP endpoints",
        ),
      );
  }
  return rows;
}

/** MCP server names and their URL or command, for the inventory row. Pure. */
function mcpNames(mcp: Source[]): string[] {
  const out: string[] = [];
  for (const s of mcp) {
    let obj: unknown;
    try {
      obj = JSON.parse(s.json);
    } catch {
      continue;
    }
    const servers = isObj(obj) && isObj(obj.mcpServers) ? obj.mcpServers : {};
    for (const [name, cfg] of Object.entries(servers)) {
      const target = isObj(cfg) ? (cfg.url ?? cfg.command) : undefined;
      out.push(typeof target === "string" ? `${name} (${target})` : name);
    }
  }
  return out;
}

/** A plugin as shown: harness and id. Pure. */
export function pluginLabel(p: UserPlugin): string {
  return `${p.harness} plugin ${p.id}`;
}

/**
 * Rows for one plugin's hooks and MCP servers, and an inventory row that names what it loads
 * (hook events, MCP servers), so a plugin nobody remembers enabling is visible in `kit check`.
 */
export function pluginRows(p: UserPlugin): SecurityCheckResult[] {
  const label = pluginLabel(p);
  const hooks = sources(p.dir, ["hooks/hooks.json"], "hooks", "hooks");
  const mcp = sources(p.dir, [".mcp.json", "mcp.json"], "mcpServers", "mcpServers");
  const events = [...new Set(hooks.flatMap((s) => hookCommands(s.json).map(([e]) => e)))];
  const servers = mcpNames(mcp);
  const what = [
    events.length > 0 ? `hooks: ${events.join(", ")}` : "no hooks",
    servers.length > 0 ? `MCP servers: ${servers.join(", ")}` : "no MCP servers",
  ].join("; ");
  const executables = executablesRow(label, p.dir);
  return [
    ...hookRows(p, label, hooks),
    ...mcpRows(p, label, mcp),
    ...(executables ? [executables] : []),
    row(`user-level ${label}`, "pass", `enabled for every project: ${what}`),
  ];
}
