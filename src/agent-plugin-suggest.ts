/**
 * Which Claude Code plugins a project should turn off, and which from the installed catalogs are
 * worth a look, judged from what the project holds (agent-plugin-signals.ts).
 *
 * Turning a plugin off in the project is safe and reversible, so `applyPluginsOff` writes it to the
 * project's `.claude/settings.local.json`, the file Claude Code reads last and git usually ignores.
 * Turning one on is never done here: a plugin runs hooks and code in every session, so the advice
 * names `kit triage` first and leaves the choice to the person.
 */
import { lstatSync, mkdirSync, readdirSync, realpathSync, renameSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { isAbsolute, join, relative, resolve } from "node:path";
import { entryExists, readRegularFileIfPresent } from "./upstream-safe-read.js";
import { stripControl } from "./upstream-sources.js";
import { writeFileExclusiveSync } from "./utils/exclusive-file.js";
import { claudePluginsRoot, userPlugins } from "./agent-user-plugins.js";
import type { SecurityCheckResult } from "./security-types.js";
import {
  PLUGIN_SIGNALS,
  projectFacts,
  signalIn,
  signalSummary,
  type ProjectFacts,
} from "./agent-plugin-signals.js";

export interface PluginAdvice {
  /** On in this project, and nothing in it uses what the plugin is for. */
  off: { id: string; looked: string }[];
  /** In an installed catalog, not on here, and the project uses what it is for. */
  look: { id: string; because: string; triage: string }[];
  /** On here, and the project uses what it is for. */
  used: { id: string; because: string }[];
  /** On here, and kit has no signals for it, so it cannot say. */
  unjudged: string[];
  /** Catalogs read, as `<marketplace>`; empty when none is installed. */
  catalogs: string[];
}

/** A plugin or marketplace name as catalogs write it; anything else is skipped, never printed. */
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
/** An https git URL with no whitespace, quote or shell metacharacter. */
const SAFE_URL = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~%-]+)*\/?$/;
const UNSHOWN = "read the catalog entry yourself: its source has characters kit will not print";

/** `value` in single quotes for a POSIX shell. Pure. */
function quoted(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/**
 * The command that triages a catalog entry before anyone turns it on. Catalog text is untrusted:
 * a local source must stay inside the catalog folder, a URL must be a plain https URL, and the path
 * is shell-quoted, so the suggestion cannot carry a second command or a terminal escape. Pure.
 */
function triageCommand(catalogDir: string, source: unknown): string {
  if (typeof source === "string" && source.startsWith("./")) {
    const abs = resolve(catalogDir, source);
    const rel = relative(catalogDir, abs);
    if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) return UNSHOWN;
    return /[\u0000-\u001f\u007f-\u009f]/.test(abs) ? UNSHOWN : `kit triage skill ${quoted(abs)}`;
  }
  if (source && typeof source === "object") {
    const url = (source as { url?: unknown }).url;
    if (typeof url === "string") return SAFE_URL.test(url) ? `kit triage repo ${url}` : UNSHOWN;
  }
  return "kit triage skill <the plugin's folder, once downloaded>";
}

/** Plugin ids (`<name>@<marketplace>`) each installed catalog lists, with how to triage each. */
function catalogIds(
  home: string,
  env: Record<string, unknown>,
): { ids: Map<string, string>; names: string[] } {
  const ids = new Map<string, string>();
  const names: string[] = [];
  const dir = join(claudePluginsRoot(home, env), "marketplaces");
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return { ids, names };
  }
  for (const m of entries) {
    try {
      const file = JSON.parse(
        readRegularFileIfPresent(join(dir, m, ".claude-plugin", "marketplace.json")) ?? "null",
      ) as { name?: unknown; plugins?: unknown };
      if (!file || typeof file !== "object") continue;
      const market = typeof file.name === "string" ? file.name : m;
      if (!Array.isArray(file.plugins)) continue;
      names.push(market);
      for (const p of file.plugins) {
        if (!p || typeof p !== "object") continue;
        const { name, source } = p as { name?: unknown; source?: unknown };
        if (typeof name === "string" && NAME.test(name) && NAME.test(market))
          ids.set(`${name}@${market}`, triageCommand(join(dir, m), source));
      }
    } catch {
      // unreadable catalog: skipped, and not named in `catalogs`
    }
  }
  return { ids, names: names.sort() };
}

/** The advice for the project at `root`, from facts read once. Read-only. */
export function pluginAdvice(
  root: string,
  home: string,
  env: Record<string, unknown> = {},
  facts: ProjectFacts = projectFacts(root),
): PluginAdvice {
  const on = new Set(
    // Only Claude Code plugins are judged: Codex reads no per-project plugin settings.
    userPlugins(home, env, join(home, ".codex"), root)
      .plugins.filter((p) => p.harness === "Claude Code")
      .map((p) => p.id),
  );
  const catalog = catalogIds(home, env);
  const known = new Map(PLUGIN_SIGNALS.map((s) => [s.id, s]));
  const advice: PluginAdvice = {
    off: [],
    look: [],
    used: [],
    unjudged: [],
    catalogs: catalog.names,
  };
  for (const id of [...on].sort()) {
    const s = known.get(id);
    if (!s) {
      advice.unjudged.push(id);
      continue;
    }
    const because = signalIn(s, facts);
    if (because) advice.used.push({ id, because });
    else advice.off.push({ id, looked: signalSummary(s) });
  }
  for (const s of PLUGIN_SIGNALS) {
    if (on.has(s.id) || !catalog.ids.has(s.id)) continue;
    const because = signalIn(s, facts);
    const triage = catalog.ids.get(s.id);
    if (because && triage) advice.look.push({ id: s.id, because, triage });
  }
  return advice;
}

/**
 * Why `.claude/settings.local.json` under `root` must not be written, or null when it may be.
 * The project is untrusted: `.claude` or the file as a symlink could point the write outside it.
 * Creates `.claude` when it is missing.
 */
function settingsTargetRefusal(root: string, dir: string, file: string): string | null {
  try {
    if (!entryExists(dir)) mkdirSync(dir);
    const st = lstatSync(dir);
    if (st.isSymbolicLink() || !st.isDirectory())
      return "is in a .claude that is a symlink or not a folder";
    if (relative(realpathSync(root), realpathSync(dir)) !== ".claude")
      return "is outside the project";
    if (entryExists(file) && lstatSync(file).isSymbolicLink()) return "is a symlink";
    return null;
  } catch (e) {
    return `could not be checked (${(e as Error).message})`;
  }
}

/** The settings object in `file` (empty when it does not exist), or why it cannot be used. */
function readSettings(file: string): { settings: Record<string, unknown> } | { error: string } {
  let text: string | null;
  try {
    text = readRegularFileIfPresent(file);
  } catch (e) {
    return { error: `could not be read (${(e as Error).message})` };
  }
  if (text === null) return { settings: {} };
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
      return { error: "is not a JSON object" };
    return { settings: parsed as Record<string, unknown> };
  } catch {
    return { error: "is not valid JSON" };
  }
}

/**
 * Turn `ids` off in the project's `.claude/settings.local.json`, keeping every other setting.
 * A symlinked target, a file that is not a regular file, and a file that is not a JSON object are
 * refused, not replaced. The new text goes to a fresh file in the same folder and is renamed into
 * place. Returns an error and writes nothing on any refusal.
 */
export function applyPluginsOff(root: string, ids: string[]): { file: string; error?: string } {
  const dir = join(root, ".claude");
  const file = join(dir, "settings.local.json");
  const refusal = settingsTargetRefusal(root, dir, file);
  if (refusal) return { file, error: refusal };
  const read = readSettings(file);
  if ("error" in read) return { file, error: read.error };
  const { settings } = read;
  const current = settings.enabledPlugins;
  const flags: Record<string, unknown> =
    current && typeof current === "object" && !Array.isArray(current)
      ? { ...(current as Record<string, unknown>) }
      : {};
  for (const id of ids) flags[id] = false;
  settings.enabledPlugins = flags;
  const staged = join(dir, `.settings.local.json.kit-${randomBytes(6).toString("hex")}`);
  try {
    writeFileExclusiveSync(staged, `${JSON.stringify(settings, null, 2)}\n`, 0o600);
    renameSync(staged, file);
  } catch (e) {
    return { file, error: `could not be written (${(e as Error).message})` };
  }
  return { file };
}

/** A value from settings, a catalog or the project, safe to print on one terminal line. Pure. */
export function shown(value: string): string {
  return stripControl(value);
}

/**
 * The `kit check` row: a low warning when plugins are on that nothing in the project uses (each
 * one runs its hooks and adds its rows here for nothing), and a pass that names what is worth a
 * look. It never fails: turning a plugin off or on is a choice, not a defect.
 */
export function pluginAdviceRow(
  root: string,
  home: string,
  env: Record<string, unknown>,
): SecurityCheckResult {
  const a = pluginAdvice(root, home, env);
  const look =
    a.look.length > 0
      ? `; worth a look: ${a.look.map((l) => shown(`${l.id} (${l.because})`)).join(", ")}`
      : "";
  if (a.off.length === 0)
    return {
      category: "exposure",
      name: "agent plugins for this project",
      status: "pass",
      detail: `no Claude Code plugin is on that the project does not use${look}`,
    };
  return {
    category: "exposure",
    name: "agent plugins for this project",
    status: "warn",
    severity: "low",
    detail: `${a.off.length} plugin(s) on that nothing here uses: ${a.off.map((o) => shown(o.id)).join(", ")}${look}`,
    suggestion: "kit agent-plugins --apply turns them off in .claude/settings.local.json",
  };
}
