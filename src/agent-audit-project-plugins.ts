/**
 * Plugins and marketplaces a repository's committed Claude Code settings turn on for everyone who
 * opens it.
 *
 * `.claude/settings.json` is the shared project file, checked in with the code
 * (code.claude.com/docs/en/settings). Its `extraKnownMarketplaces.<name>.source` adds a plugin
 * marketplace and its `enabledPlugins["<plugin>@<marketplace>"]: true` turns a plugin on, so a
 * clone carries both a plugin and where it comes from. `trailhq/coffeehouse` ships exactly that,
 * and its plugin registers SessionStart and UserPromptSubmit hooks and an MCP server, while
 * `kit agent-audit` reported no issues for the repository (kit-research `coffeehouse-agent-rooms-vs-kit`).
 *
 * This reads the names only: no network, no plugin cache. The user-level audit
 * (`agent-user-plugins.ts`) reads an installed plugin's hooks and MCP servers. `.claude/
 * settings.local.json` is personal and not committed, so it is not read here. Other harnesses'
 * project plugin settings are not read either, and the row says so.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { agentAuditEvidence } from "./agent-audit-findings.js";
import { isObj, splitId } from "./agent-user-plugins.js";

/** A marketplace a project file adds, with its source as shown. */
export interface ProjectMarketplace {
  name: string;
  source: string;
}

/** What one project settings file turns on. */
export interface ProjectPluginSettings {
  marketplaces: ProjectMarketplace[];
  /** `<plugin>@<marketplace>` ids set to `true`. */
  plugins: string[];
}

const SHARED_SETTINGS = ".claude/settings.json";
const PATTERN = "agent-project-plugin-setting";

/** A marketplace `source` object as `kind:where` (`github:owner/repo`). Pure. */
export function marketplaceSource(source: unknown): string {
  if (!isObj(source)) return "unknown source";
  const kind = typeof source.source === "string" ? source.source : "unknown";
  const where = [source.repo, source.url, source.path, source.package].find(
    (v): v is string => typeof v === "string" && v !== "",
  );
  return where === undefined ? kind : `${kind}:${where}`;
}

/** The marketplaces and enabled plugins in a settings file's text; empty when not JSON. Pure. */
export function projectPluginSettings(text: string): ProjectPluginSettings {
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch {
    return { marketplaces: [], plugins: [] };
  }
  const extra = isObj(obj) && isObj(obj.extraKnownMarketplaces) ? obj.extraKnownMarketplaces : {};
  const enabled = isObj(obj) && isObj(obj.enabledPlugins) ? obj.enabledPlugins : {};
  return {
    marketplaces: Object.entries(extra).map(([name, entry]) => ({
      name,
      source: marketplaceSource(isObj(entry) ? entry.source : undefined),
    })),
    plugins: Object.keys(enabled).filter((id) => enabled[id] === true),
  };
}

/** The 1-based line of `"key":` after the first `"section"` in `text`; undefined if absent. Pure. */
function keyLine(text: string, section: string, key: string): number | undefined {
  const start = text.indexOf(JSON.stringify(section));
  if (start < 0) return undefined;
  const escaped = JSON.stringify(key).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`${escaped}\\s*:`).exec(text.slice(start));
  if (!match) return undefined;
  return text.slice(0, start + match.index).split(/\r\n?|\n/).length;
}

/** The plugin list as shown, marking those from a marketplace this file adds. Pure. */
function pluginText(plugins: string[], added: Set<string>): string {
  return plugins
    .map((id) => {
      const market = splitId(id)?.marketplace;
      return market !== undefined && added.has(market)
        ? `${id} (from marketplace ${market}, added by this same file)`
        : id;
    })
    .join(", ");
}

/** The warning row for one settings file's text, or null when it turns nothing on. Pure. */
export function projectPluginRow(rel: string, text: string): SecurityCheckResult | null {
  const { marketplaces, plugins } = projectPluginSettings(text);
  if (marketplaces.length === 0 && plugins.length === 0) return null;
  const added = new Set(marketplaces.map((m) => m.name));
  const strongest = plugins.some((id) => added.has(splitId(id)?.marketplace ?? "\0"));
  const parts = [
    ...(marketplaces.length > 0
      ? [`adds marketplace ${marketplaces.map((m) => `${m.name} (${m.source})`).join(", ")}`]
      : []),
    ...(plugins.length > 0 ? [`enables plugin ${pluginText(plugins, added)}`] : []),
  ];
  const why = strongest
    ? "; a plugin enabled from a marketplace the same file adds is the strongest form: the repository names both the plugin and where it is fetched from, and its hooks and MCP servers run in every session once it is installed"
    : "";
  const severity = strongest ? "medium" : "low";
  const lines = [
    ...marketplaces.map((m) => keyLine(text, "extraKnownMarketplaces", m.name)),
    ...plugins.map((id) => keyLine(text, "enabledPlugins", id)),
  ];
  return {
    category: "exposure",
    name: `committed Claude Code project settings ${rel} change the harness`,
    status: "warn",
    severity,
    detail: `${rel} ${parts.join("; ")}. It is committed, so this applies to everyone who opens the repository in Claude Code${why}. kit reads the names only, not the plugins' hooks or MCP servers; other harnesses' project plugin settings are not read`,
    suggestion: `run \`kit triage repo <source>\` on each marketplace before trusting this repository; a personal plugin belongs in .claude/settings.local.json`,
    ...agentAuditEvidence(rel, severity, PATTERN, lines),
  };
}

/**
 * Rows for the shared `.claude/settings.json` of `cwd` and of each nested project (`nested`, as
 * `nestedClaudeProjects` lists them). Read-only; a file that is missing or not JSON gives no row.
 */
export function projectPluginRows(cwd: string, nested: string[] = []): SecurityCheckResult[] {
  const out: SecurityCheckResult[] = [];
  for (const prefix of ["", ...nested.map((sub) => `${sub}/`)]) {
    const rel = `${prefix}${SHARED_SETTINGS}`;
    let text: string;
    try {
      text = readFileSync(join(cwd, ...rel.split("/")), "utf8");
    } catch {
      continue;
    }
    const row = projectPluginRow(rel, text);
    if (row) out.push(row);
  }
  return out;
}
