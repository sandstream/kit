/**
 * kit — agent-toolchain SBOM (G5).
 *
 * The LLM supply-chain literature (Wang et al., arXiv:2404.12736 / ACM TOSEM
 * 34(5), doi:10.1145/3708531) names an SBOM
 * for the AI/LLM *toolchain* as an unrealized transparency/security opportunity: the
 * pieces an agent actually loads — skills, MCP servers, plugins — are supply-chain
 * components too, but no lockfile lists them, so today's SBOM can't see them.
 *
 * This maps those agent-toolchain pieces into the SAME CycloneDX/SPDX `Component`
 * shape kit already emits for npm deps, so `kit sbom --agent` produces one BOM that
 * covers both. Pure + deterministic (data → components); discovery is best-effort and
 * kept separate.
 */
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, existsSync, lstatSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { ProfileMcpComponent } from "./profile/schema.js";
import type { Component } from "./sbom.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

export type AgentComponentKind = "skill" | "mcp-server" | "plugin";

export interface AgentComponentInput {
  name: string;
  version?: string;
  /** Provenance: a file path, server command, or source string. */
  source?: string;
}

export interface AgentToolchainInput {
  skills?: AgentComponentInput[];
  mcpServers?: AgentComponentInput[];
  plugins?: AgentComponentInput[];
}

const DEFAULT_VERSION = "0.0.0";

/** purl namespace per kind — `pkg:generic/<kind>/<name>@<version>`. */
function agentPurl(kind: AgentComponentKind, name: string, version: string): string {
  return `pkg:generic/${kind}/${encodeURIComponent(name)}@${version}`;
}

/**
 * Map discovered agent-toolchain pieces into SBOM `Component`s. Pure + deterministic:
 * de-duplicated by (kind, name, version) and sorted for a stable BOM. An unversioned
 * piece gets `0.0.0` (the registry/config rarely pins agent components).
 */
export function agentToolchainComponents(input: AgentToolchainInput): Component[] {
  const out: Component[] = [];
  const seen = new Set<string>();
  const add = (kind: AgentComponentKind, items: AgentComponentInput[] | undefined) => {
    for (const it of items ?? []) {
      if (!it.name || !it.name.trim()) continue;
      const version = it.version?.trim() || DEFAULT_VERSION;
      const key = `${kind}:${it.name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({
        name: it.name,
        version,
        type: "application",
        purl: agentPurl(kind, it.name, version),
        provenance: it.source ? `${kind}: ${it.source}` : kind,
      });
    }
  };
  add("skill", input.skills);
  add("mcp-server", input.mcpServers);
  add("plugin", input.plugins);
  return out.sort((a, b) => (a.purl ?? a.name).localeCompare(b.purl ?? b.name));
}

/**
 * Extract MCP servers from a parsed agent/editor config object (Claude/Cursor/VSCode
 * nest them under `mcpServers` or `servers`). Pure. Returns [] on anything unexpected.
 */
export function mcpServersFromConfig(json: unknown): AgentComponentInput[] {
  if (!json || typeof json !== "object") return [];
  const obj = json as Record<string, unknown>;
  const servers = (obj.mcpServers ?? obj.servers) as Record<string, unknown> | undefined;
  if (!servers || typeof servers !== "object") return [];
  const out: AgentComponentInput[] = [];
  for (const [name, def] of Object.entries(servers)) {
    const d = (def ?? {}) as Record<string, unknown>;
    const command = typeof d.command === "string" ? d.command : undefined;
    const url = typeof d.url === "string" ? d.url : undefined;
    out.push({ name, source: command ?? url });
  }
  return out;
}

/**
 * Where a project's skills live, per harness: Claude Code's `.claude/skills`, then Codex's
 * `.agents/skills` and `.codex/skills` (where older Codex versions installed them). Reading only
 * the first left every Codex skill out of `kit insight` and `kit profile freeze` (kit-research
 * `uber-skills-at-scale-vs-kit`).
 */
export const PROJECT_SKILL_DIRS = [".claude/skills", ".agents/skills", ".codex/skills"] as const;

/** JSON MCP configs: Claude Code, Cursor and VS Code nest servers under `mcpServers`/`servers`. */
const MCP_JSON_CONFIGS = [".mcp.json", ".claude.json", ".cursor/mcp.json", ".vscode/mcp.json"];
const MCP_CODEX_CONFIG = ".codex/config.toml";

/** Codex's project MCP servers: the `[mcp_servers.<name>]` tables in `.codex/config.toml`. */
function codexMcpServers(cwd: string): AgentComponentInput[] {
  try {
    const parsed = parseToml(readFileSync(resolve(cwd, MCP_CODEX_CONFIG), "utf8"));
    return mcpServersFromConfig({ mcpServers: parsed.mcp_servers });
  } catch {
    return []; // missing/malformed config — skip
  }
}

function jsonMcpServers(cwd: string, rel: string): AgentComponentInput[] {
  try {
    return mcpServersFromConfig(JSON.parse(readFileSync(resolve(cwd, rel), "utf8")));
  } catch {
    return []; // missing/malformed config — skip
  }
}

const MAX_MCP_CONFIG_BYTES = 16 * 1024 * 1024;

function isObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === null || prototype === Object.prototype;
}

function configStat(path: string) {
  try {
    return lstatSync(path, { bigint: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

/** Missing files are normal. Present files must yield a single unambiguous server map. */
function readMcpMap(cwd: string, rel: string): Record<string, unknown> {
  const root = resolve(cwd);
  const path = resolve(root, rel);
  const parent = dirname(path);
  if (parent !== root) {
    const directory = configStat(parent);
    if (!directory) return {};
    if (!directory.isDirectory()) throw new Error("unsupported MCP directory");
  }
  const stat = configStat(path);
  if (!stat) return {};
  if (!stat.isFile()) throw new Error("unsupported MCP file");
  const bytes = readRegularFileBytesIfPresent(path, MAX_MCP_CONFIG_BYTES, stat);
  if (!bytes) throw new Error("MCP file disappeared");
  if (rel === MCP_CODEX_CONFIG) {
    const config = parseToml(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return serverMap(config.mcp_servers);
  }
  const parsed = parseJsonObject(bytes, MAX_MCP_CONFIG_BYTES);
  if ("issues" in parsed) throw new Error("invalid MCP JSON");
  const { mcpServers, servers } = parsed.value;
  if (mcpServers !== undefined && servers !== undefined) throw new Error("ambiguous MCP map");
  return serverMap(mcpServers === undefined ? servers : mcpServers);
}

function serverMap(value: unknown): Record<string, unknown> {
  if (value === undefined) return {};
  if (!isObject(value)) throw new Error("invalid MCP map");
  return value;
}

function staticText(value: unknown): value is string {
  return typeof value === "string" && !value.includes("\0") && !value.includes("${");
}

function nonemptyStaticText(value: unknown): value is string {
  return staticText(value) && value.trim().length > 0;
}

function emptySetting(value: unknown): boolean {
  return value === undefined || (isObject(value) && Object.keys(value).length === 0);
}

const STDIO_FIELDS = new Set(["type", "enabled", "command", "args", "cwd", "env"]);
const HTTP_FIELDS = new Set(["type", "enabled", "url", "headers"]);

function stdioLaunch(def: Record<string, unknown>): readonly unknown[] | undefined {
  const { command, args, cwd, env, type } = def;
  if (
    Object.keys(def).some((key) => !STDIO_FIELDS.has(key)) ||
    (type !== undefined && type !== "stdio") ||
    !nonemptyStaticText(command) ||
    (args !== undefined && (!Array.isArray(args) || !args.every(staticText))) ||
    (cwd !== undefined && !nonemptyStaticText(cwd)) ||
    !emptySetting(env)
  )
    return undefined;
  return ["stdio", type ?? null, command, args ?? [], cwd ?? null];
}

function httpLaunch(def: Record<string, unknown>): readonly unknown[] | undefined {
  const { url, headers, type } = def;
  if (
    Object.keys(def).some((key) => !HTTP_FIELDS.has(key)) ||
    (type !== undefined && type !== "http" && type !== "sse") ||
    !emptySetting(headers) ||
    !staticText(url) ||
    !/^https?:\/\//i.test(url) ||
    /[?#\\\s]/.test(url)
  )
    return undefined;
  const endpoint = URL.parse(url);
  if (!endpoint || endpoint.username || endpoint.password) return undefined;
  return ["http", type ?? null, url];
}

function staticLaunch(def: unknown): readonly unknown[] | undefined {
  if (!isObject(def) || (def.enabled !== undefined && typeof def.enabled !== "boolean")) {
    return undefined;
  }
  const launch = Object.hasOwn(def, "command") ? stdioLaunch(def) : httpLaunch(def);
  return launch ? [def.enabled ?? null, ...launch] : undefined;
}

type McpLaunch = { path: string; launch: readonly unknown[] | undefined };

function collectLaunches(cwd: string, rel: string, byName: Map<string, McpLaunch[]>): void {
  const entries = Object.entries(readMcpMap(cwd, rel));
  if (entries.some(([name]) => !name.trim() || /[\x00-\x1f\x7f]/.test(name))) {
    throw new Error("invalid MCP server name");
  }
  for (const [name, def] of entries) {
    const launches = byName.get(name) ?? [];
    launches.push({ path: rel, launch: staticLaunch(def) });
    byName.set(name, launches);
  }
}

/** Inventory of supported project launch declarations, with no raw launch values in the result. */
export function discoverProfileMcp(cwd: string): {
  servers: ProfileMcpComponent[];
  issues: string[];
} {
  const byName = new Map<string, McpLaunch[]>();
  const issues: string[] = [];
  for (const rel of [...MCP_JSON_CONFIGS, MCP_CODEX_CONFIG]) {
    try {
      collectLaunches(cwd, rel, byName);
    } catch {
      issues.push(rel);
    }
  }
  const servers = [...byName].map(([name, launches]) => {
    if (launches.some(({ launch }) => !launch)) return { name };
    const launch_sha256 = createHash("sha256")
      .update(JSON.stringify(["kit-profile-mcp-launch-v1", name, launches]))
      .digest("hex");
    return { name, launch_sha256 };
  });
  return { servers: servers.sort((a, b) => a.name.localeCompare(b.name)), issues };
}

/** The skill directories under `cwd/<rel>` that hold a SKILL.md. Missing dir → []. */
function skillsIn(cwd: string, rel: string): AgentComponentInput[] {
  const dir = resolve(cwd, rel);
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && existsSync(resolve(dir, e.name, "SKILL.md")))
      .map((e) => ({ name: e.name, source: `${rel}/${e.name}` }));
  } catch {
    return []; // no skills dir — fine
  }
}

/** The first entry for each name, in order. */
function firstByName(items: AgentComponentInput[]): AgentComponentInput[] {
  const seen = new Set<string>();
  return items.filter((it) => !seen.has(it.name) && seen.add(it.name));
}

export function discoverAgentSkills(cwd: string): AgentComponentInput[] {
  return firstByName(PROJECT_SKILL_DIRS.flatMap((rel) => skillsIn(cwd, rel)));
}

/**
 * Best-effort, defensive discovery of the agent-toolchain pieces loaded under
 * `cwd` — skills (each `<dir>/<name>/SKILL.md` for every PROJECT_SKILL_DIRS entry) and MCP
 * servers (union across the JSON configs and Codex's `.codex/config.toml`), each name once,
 * the first harness's entry kept. Pure filesystem read; missing/malformed inputs are skipped,
 * never thrown. Shared by `kit sbom --agent` and `kit insight` so both see the SAME loaded set.
 */
export function discoverAgentToolchain(cwd: string): {
  skills: AgentComponentInput[];
  mcpServers: AgentComponentInput[];
} {
  const skills = discoverAgentSkills(cwd);
  const mcpServers = firstByName([
    ...MCP_JSON_CONFIGS.flatMap((rel) => jsonMcpServers(cwd, rel)),
    ...codexMcpServers(cwd),
  ]);
  return { skills, mcpServers };
}

/**
 * Best-effort discovery of the plugins a project loads: the `kitPlugins` array in
 * `package.json` (npm package names; the same list `loadPluginAdapters` consumes). When the
 * plugin is installed, its version is read from `node_modules/<name>/package.json`. Pure
 * filesystem read; missing/malformed inputs yield `[]`, never throw — matching
 * `discoverAgentToolchain`'s defensive posture. Kept separate so it can be composed without
 * changing `discoverAgentToolchain`'s shape (and its `kit sbom --agent` / `kit insight` callers).
 */
export function discoverPlugins(cwd: string): AgentComponentInput[] {
  let names: string[];
  try {
    const pkg = JSON.parse(readFileSync(resolve(cwd, "package.json"), "utf8")) as Record<
      string,
      unknown
    >;
    const raw = pkg.kitPlugins;
    names = Array.isArray(raw) ? raw.filter((p): p is string => typeof p === "string") : [];
  } catch {
    return [];
  }
  const out: AgentComponentInput[] = [];
  for (const name of names) {
    let version: string | undefined;
    try {
      const dep = JSON.parse(
        readFileSync(resolve(cwd, "node_modules", name, "package.json"), "utf8"),
      ) as Record<string, unknown>;
      if (typeof dep.version === "string") version = dep.version;
    } catch {
      /* plugin not installed — declared name only */
    }
    out.push({ name, version, source: "package.json:kitPlugins" });
  }
  return out;
}
