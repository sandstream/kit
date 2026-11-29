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
import type { KitProfile, ProfileHookComponent, ProfileMcpComponent } from "./schema.js";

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
   * Kinds that exist in the project but have no list in this profile.
   * Live hooks require a recorded list for verification.
   */
  notRecorded: ComponentKind[];
  /** Project-relative files whose MCP declarations could not be verified. */
  mcpIssues?: string[];
  /** Project-relative files or safe descriptions of incomplete hook discovery. */
  hookIssues?: string[];
  /** Count of drift entries, discovery issues, unrecorded hooks and vault drift. */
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
  hooks: ProfileHookComponent[];
  hookIssues?: string[];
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

function hookStatus(declared: ProfileHookComponent, found: ProfileHookComponent): DriftStatus {
  if (!declared.definition_sha256 || !found.definition_sha256) return "unverified";
  if (declared.definition_sha256 !== found.definition_sha256) return "identity-drift";
  if (Boolean(declared.version) !== Boolean(found.version)) return "unverified";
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

/** Compare identities and keep duplicate declarations unverified. */
function driftForIdentityKind<T extends DiscoveredComponent>(
  kind: "mcp" | "hook",
  declared: T[] | undefined,
  found: T[],
  compare: (declared: T, found: T) => DriftStatus,
): DriftEntry[] {
  const names = new Set<string>();
  const ambiguous = new Set<string>();
  for (const { name } of declared ?? []) {
    if (names.has(name)) ambiguous.add(name);
    names.add(name);
  }

  const entries = driftForKind(kind, declared, found, compare);
  for (const entry of entries) {
    if (ambiguous.has(entry.name)) entry.status = "unverified";
  }
  return entries;
}

/**
 * A legacy profile lacks a hook list. The report flags this boundary in `notRecorded`.
 */
function hookDrift(declared: KitProfile, actual: DiscoveredState): DriftEntry[] {
  return declared.hooks
    ? driftForIdentityKind("hook", declared.hooks, actual.hooks, hookStatus)
    : [];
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

/** Kinds with a declaration and no audited discovery method. */
function unauditedKinds(declared: KitProfile, actual: DiscoveredState): ComponentKind[] {
  const kinds: ComponentKind[] = [];
  if ((declared.workflows?.length ?? 0) > 0 && actual.workflows === null) kinds.push("workflow");
  if ((declared.plugins?.length ?? 0) > 0 && actual.plugins === null) kinds.push("plugin");
  return kinds;
}

/**
 * Pure declared-vs-discovered drift. Same inputs → same output (no clock, no randomness), so
 * it is safe to diff in CI.
 */
export function computeProfileDrift(declared: KitProfile, actual: DiscoveredState): ProfileDrift {
  const entries: DriftEntry[] = [
    ...driftForKind("skill", declared.skills, actual.skills),
    ...driftForIdentityKind("mcp", declared.mcp, actual.mcp, mcpStatus),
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

  const vault = vaultDrift(declared, actual);

  const notRecorded = kindsNotRecorded(declared, actual);
  const mcpIssues = actual.mcpIssues ?? [];
  const hookIssues = actual.hookIssues ?? [];
  const driftCount =
    entries.filter((e) => e.status !== "in-sync").length +
    mcpIssues.length +
    hookIssues.length +
    (notRecorded.includes("hook") ? 1 : 0) +
    (vault?.status === "drift" ? 1 : 0);
  return {
    entries,
    vault,
    unaudited: unauditedKinds(declared, actual),
    notRecorded,
    ...(mcpIssues.length > 0 ? { mcpIssues } : {}),
    ...(hookIssues.length > 0 ? { hookIssues } : {}),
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
  const { servers, issues: mcpIssues } = discoverProfileMcp(cwd);
  const { hooks, issues: hookIssues } = discoverHooks(cwd);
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
    ...(mcpIssues.length > 0 ? { mcpIssues } : {}),
    workflows: null,
    plugins: plugins.map((p) => ({ name: p.name, version: p.version })),
    hooks,
    ...(hookIssues.length > 0 ? { hookIssues } : {}),
    codeTools: discoverCodeTools(cwd, codeToolPaths),
    vaultStore,
  };
}
