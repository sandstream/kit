/**
 * kit project profile — declared-vs-discovered drift (Pillar 4 step 2).
 * The profile (`schema.ts`) DECLARES the intended toolchain; this module measures how far
 * the actual project has drifted from that declaration. Split in two:
 *
 *   - `computeProfileDrift(declared, actual)` — PURE comparison, fully unit-testable against
 *     fixtures. Same discipline as the insight loop's pure `usage-scan` core.
 *   - `discoverActualState(cwd)` — the thin, best-effort filesystem wiring that gathers the
 *     "actual" snapshot from project configuration and files.
 *
 * Deterministic + zero-LLM: drift is set difference and exact identity or version comparison.
 * The CLI reports drift for the operator to act on.
 *
 * HONESTY (no false green): a kind whose actual state cannot be discovered yet (workflows,
 * plugins — their discovery lands in step 4) is reported as UNAUDITED when the profile declares
 * entries for it — never silently counted as "in sync". Unknown ≠ clean.
 */
import { resolve } from "node:path";
import { loadConfig } from "../config.js";
import { discoverAgentSkills, discoverPlugins, discoverProfileMcp } from "../agent-sbom.js";
import { discoverCodeTools } from "./code-tools.js";
import { discoverHooks } from "./hooks.js";
import type { KitProfile, ProfileMcpComponent } from "./schema.js";

export type ComponentKind = "skill" | "mcp" | "workflow" | "plugin" | "hook" | "code-tool";

export type DriftStatus =
  "in-sync" | "version-drift" | "identity-drift" | "unverified" | "removed" | "added";

export interface DriftEntry {
  kind: ComponentKind;
  name: string;
  status: DriftStatus;
  /** Declared version (if the profile pinned one). */
  declared?: string;
  /** Discovered version (if known). */
  found?: string;
}

export interface VaultDrift {
  status: "in-sync" | "drift";
  declared?: string;
  found?: string;
}

export interface ProfileDrift {
  /** Per-component drift, sorted deterministically (kind, then name, then status). */
  entries: DriftEntry[];
  /** Vault-store drift, or null when the profile declares no store to check. */
  vault: VaultDrift | null;
  /**
   * Component kinds the profile DECLARES but whose actual state can't be discovered yet
   * (reported honestly, never folded into "clean"). Sorted, de-duplicated.
   */
  unaudited: ComponentKind[];
  /**
   * Kinds that exist in the project but that this profile has no list for, because it was frozen
   * before kit recorded them. Not judged and not drift: `kit profile freeze` records them.
   */
  notRecorded: ComponentKind[];
  /** Project-relative files whose MCP declarations could not be verified. */
  mcpIssues?: string[];
  /** Count of entries outside in-sync, MCP discovery issues and a vault drift if present. */
  driftCount: number;
  /** True when driftCount is zero. Unaudited kinds do not make it dirty. */
  clean: boolean;
}

export interface DiscoveredComponent {
  name: string;
  version?: string;
}

export interface DiscoveredState {
  skills: DiscoveredComponent[];
  mcp: ProfileMcpComponent[];
  mcpIssues?: string[];
  /** null = discovery for this kind is not available yet (UNKNOWN, not empty). */
  workflows: DiscoveredComponent[] | null;
  plugins: DiscoveredComponent[] | null;
  /** Hooks of the project's `.claude/settings.json`. */
  hooks: DiscoveredComponent[];
  /** Files matched by the profile's `code_tool_paths`; null or absent when none are declared. */
  codeTools?: DiscoveredComponent[] | null;
  /** Global vault store from `.kit.toml` `secrets.store`, or undefined if none/unreadable. */
  vaultStore?: string;
}

/** Fixed kind order for stable output. */
const KIND_ORDER: Record<ComponentKind, number> = {
  skill: 0,
  mcp: 1,
  workflow: 2,
  plugin: 3,
  hook: 4,
  "code-tool": 5,
};

/** Versions can differ only when the profile pins a version and the actual version is known. */
function versionStatus(declared: DiscoveredComponent, found: DiscoveredComponent): DriftStatus {
  return declared.version && found.version && declared.version !== found.version
    ? "version-drift"
    : "in-sync";
}

function mcpStatus(declared: ProfileMcpComponent, found: ProfileMcpComponent): DriftStatus {
  if (!declared.launch_sha256 || !found.launch_sha256) return "unverified";
  if (declared.launch_sha256 !== found.launch_sha256) return "identity-drift";
  return versionStatus(declared, found);
}

/** Compare one component kind's declared set against its discovered set. */
function driftForKind<T extends DiscoveredComponent>(
  kind: ComponentKind,
  declared: T[] | undefined,
  found: T[] | null,
  compare: (declared: T, found: T) => DriftStatus = versionStatus,
): DriftEntry[] {
  const entries: DriftEntry[] = [];
  const declaredList = declared ?? [];
  // Discovery unavailable for this kind — the caller records it as unaudited; emit nothing.
  if (found === null) return entries;

  const foundByName = new Map(found.map((c) => [c.name, c]));
  const declaredNames = new Set(declaredList.map((c) => c.name));

  for (const d of declaredList) {
    const f = foundByName.get(d.name);
    if (!f) {
      entries.push({ kind, name: d.name, status: "removed", declared: d.version });
      continue;
    }
    entries.push({
      kind,
      name: d.name,
      status: compare(d, f),
      declared: d.version,
      found: f.version,
    });
  }

  for (const f of found) {
    if (!declaredNames.has(f.name)) {
      entries.push({ kind, name: f.name, status: "added", found: f.version });
    }
  }

  return entries;
}

/** Compare MCP identities and keep duplicate declarations unverified. */
function mcpDrift(
  declared: ProfileMcpComponent[] | undefined,
  found: ProfileMcpComponent[],
): DriftEntry[] {
  const names = new Set<string>();
  const ambiguous = new Set<string>();
  for (const { name } of declared ?? []) {
    if (names.has(name)) ambiguous.add(name);
    names.add(name);
  }

  const entries = driftForKind("mcp", declared, found, mcpStatus);
  for (const entry of entries) {
    if (ambiguous.has(entry.name)) entry.status = "unverified";
  }
  return entries;
}

/**
 * Hook drift. A profile frozen before hooks were recorded has no list: comparing it against the
 * hooks found would call every one of them "added", so it is not judged.
 */
function hookDrift(declared: KitProfile, actual: DiscoveredState): DriftEntry[] {
  return declared.hooks ? driftForKind("hook", declared.hooks, actual.hooks) : [];
}

/** Code-tool drift, judged only when the profile declares paths and holds a frozen list. */
function codeToolDrift(declared: KitProfile, actual: DiscoveredState): DriftEntry[] {
  const found = actual.codeTools ?? null;
  return declared.code_tools && found ? driftForKind("code-tool", declared.code_tools, found) : [];
}

/** Kinds present in the project that this profile was frozen without a list for. */
function kindsNotRecorded(declared: KitProfile, actual: DiscoveredState): ComponentKind[] {
  const out: ComponentKind[] = [];
  if (!declared.hooks && actual.hooks.length > 0) out.push("hook");
  if (!declared.code_tools && (actual.codeTools?.length ?? 0) > 0) out.push("code-tool");
  return out;
}

/** Compare the configured vault store when the profile pins one. */
function vaultDrift(declared: KitProfile, actual: DiscoveredState): VaultDrift | null {
  const declaredStore = declared.vault?.store;
  if (declaredStore === undefined) return null;
  return {
    status: declaredStore === actual.vaultStore ? "in-sync" : "drift",
    declared: declaredStore,
    found: actual.vaultStore,
  };
}

/**
 * Pure declared-vs-discovered drift. Same inputs → same output (no clock, no randomness), so
 * it is safe to diff in CI.
 */
export function computeProfileDrift(declared: KitProfile, actual: DiscoveredState): ProfileDrift {
  const entries: DriftEntry[] = [
    ...driftForKind("skill", declared.skills, actual.skills),
    ...mcpDrift(declared.mcp, actual.mcp),
    ...driftForKind("workflow", declared.workflows, actual.workflows),
    ...driftForKind("plugin", declared.plugins, actual.plugins),
    ...hookDrift(declared, actual),
    ...codeToolDrift(declared, actual),
  ];

  entries.sort(
    (a, b) =>
      KIND_ORDER[a.kind] - KIND_ORDER[b.kind] ||
      a.name.localeCompare(b.name) ||
      a.status.localeCompare(b.status),
  );

  // Unaudited: a kind the profile declares but whose actual state we can't discover.
  const unaudited: ComponentKind[] = [];
  if ((declared.workflows?.length ?? 0) > 0 && actual.workflows === null)
    unaudited.push("workflow");
  if ((declared.plugins?.length ?? 0) > 0 && actual.plugins === null) unaudited.push("plugin");

  const vault = vaultDrift(declared, actual);

  const mcpIssues = actual.mcpIssues ?? [];
  const driftCount =
    entries.filter((e) => e.status !== "in-sync").length +
    mcpIssues.length +
    (vault?.status === "drift" ? 1 : 0);

  const notRecorded = kindsNotRecorded(declared, actual);
  return {
    entries,
    vault,
    unaudited,
    notRecorded,
    ...(mcpIssues.length > 0 ? { mcpIssues } : {}),
    driftCount,
    clean: driftCount === 0,
  };
}

/**
 * Best-effort snapshot of the ACTUAL project state, mirroring `discoverAgentToolchain`'s
 * defensive posture: missing/malformed inputs degrade to "unknown", never throw. Plugins are
 * discovered from `package.json` `kitPlugins` (so plugin drift is auditable); workflows remain
 * `null` — there is no on-disk workflow convention to reconcile against yet, so drift honestly
 * reports declared workflows as unaudited rather than pretending they are absent.
 */
export async function discoverActualState(
  cwd = process.cwd(),
  codeToolPaths?: readonly string[],
): Promise<DiscoveredState> {
  const skills = discoverAgentSkills(cwd);
  const { servers, issues } = discoverProfileMcp(cwd);
  const plugins = discoverPlugins(cwd);
  let vaultStore: string | undefined;
  try {
    const cfg = await loadConfig(resolve(cwd, ".kit.toml"));
    vaultStore = cfg.secrets?.store;
  } catch {
    /* no / unreadable .kit.toml — vault store unknown */
  }
  return {
    skills: skills.map((s) => ({ name: s.name, version: s.version })),
    mcp: servers,
    ...(issues.length > 0 ? { mcpIssues: issues } : {}),
    workflows: null,
    plugins: plugins.map((p) => ({ name: p.name, version: p.version })),
    hooks: discoverHooks(cwd),
    codeTools: discoverCodeTools(cwd, codeToolPaths),
    vaultStore,
  };
}
