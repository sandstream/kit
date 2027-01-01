/**
 * Gate-fire proof overview and staleness evaluation (Proof steps 1b and 1c).
 *
 * - Step 1b: overview per agent (`harness`) and host program (`program`): last proof, when,
 *   folder, settings folder. Never reports `works: true` or `proved` from configuration alone.
 * - Step 1c: a recorded refusal goes stale when kit's version changes, the active hook file
 *   changes, the settings folder changes (path or config contents), or after 7 days.
 */
import { existsSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { sameDirectory, type HarnessEnv } from "./claude-config-home.js";
import {
  configFolderForHarness,
  detectProbeProgram,
  fingerprintHookFiles,
  fingerprintSettingsFolder,
  type GateProbeRecord,
  type ProbeContext,
  type ProbeHarness,
} from "./gate-probe.js";

const GATE_PROOF_MAX_AGE_DAYS = 7;
export const GATE_PROOF_MAX_AGE_MS = GATE_PROOF_MAX_AGE_DAYS * 86_400_000;

export type GateProofStaleReason =
  | "kit-version-changed"
  | "hook-file-changed"
  | "settings-folder-changed"
  | "expired-7d"
  | "dated-in-the-future";

/** How far ahead of this computer's clock a date may be: two computers never agree exactly. */
export const CLOCK_SKEW_MS = 5 * 60_000;

export type GateProofOverviewStatus = "proved" | "stale" | "did-not-fire" | "never-proved";

export interface GateProofOverviewEntry {
  harness: ProbeHarness;
  program: string;
  folder: string;
  config_folder: string;
  status: GateProofOverviewStatus;
  /** True ONLY when a recorded refusal exists and is not stale. Never true from configuration. */
  works: boolean;
  /** Informational: whether hook configuration files exist on disk for this harness. */
  configured: boolean;
  last_proof_at: string | null;
  last_event_at: string | null;
  kit_version: string | null;
  stale_reasons: GateProofStaleReason[];
  summary: string;
}

export interface GateProofOverview {
  generated_at: string;
  current_folder: string;
  current_kit_version: string;
  max_age_days: number;
  entries: GateProofOverviewEntry[];
}

export interface StalenessOptions {
  currentKitVersion: string;
  home?: string;
  env?: HarnessEnv;
  nowMs?: number;
}

export interface OverviewOptions {
  cwd?: string;
  home?: string;
  env?: HarnessEnv;
  currentKitVersion: string;
  nowMs?: number;
}

const KNOWN_HARNESSES: readonly ProbeHarness[] = ["claude-code", "codex", "antigravity"];

function canonicalFolder(dir: string): string {
  try {
    return realpathSync.native(dir);
  } catch {
    return resolve(dir);
  }
}

function isHarnessConfigured(harness: ProbeHarness, folder: string, configFolder: string): boolean {
  if (harness === "claude-code") {
    return (
      existsSync(join(folder, ".claude", "settings.json")) ||
      existsSync(join(folder, ".claude", "settings.local.json")) ||
      (configFolder !== "" && existsSync(join(configFolder, "settings.json")))
    );
  }
  if (harness === "codex") {
    return (
      existsSync(join(folder, ".codex", "hooks.json")) ||
      existsSync(join(folder, ".codex", "config.toml")) ||
      (configFolder !== "" &&
        (existsSync(join(configFolder, "hooks.json")) ||
          existsSync(join(configFolder, "config.toml"))))
    );
  }
  if (harness === "antigravity") {
    return (
      existsSync(join(folder, ".agents", "hooks.json")) ||
      (configFolder !== "" && existsSync(join(configFolder, "hooks.json")))
    );
  }
  return false;
}

function settingsFolderChanged(refusal: ProbeContext, home: string, env: HarnessEnv): boolean {
  if (refusal.harness !== "unknown" && refusal.config_folder) {
    const activeConfig = configFolderForHarness(refusal.harness, refusal.folder, home, env);
    if (activeConfig && !sameDirectory(refusal.config_folder, activeConfig)) return true;
  }
  if (!refusal.settings_hash) return false;
  return fingerprintSettingsFolder(refusal.config_folder) !== refusal.settings_hash;
}

function hookFilesChanged(refusal: ProbeContext): boolean {
  if (!refusal.hook_hash) return false;
  return (
    fingerprintHookFiles(refusal.harness, refusal.folder, refusal.config_folder) !==
    refusal.hook_hash
  );
}

/** Pure staleness check (step 1c): version, 7-day age, settings folder, and hook files. */
export function evaluateProofStaleness(
  refusal: ProbeContext,
  opts: StalenessOptions,
): GateProofStaleReason[] {
  const reasons: GateProofStaleReason[] = [];
  const home = opts.home ?? homedir();
  const env = opts.env ?? process.env;
  const nowMs = opts.nowMs ?? Date.now();

  if (refusal.kit_version !== opts.currentKitVersion) reasons.push("kit-version-changed");
  const at = Date.parse(refusal.timestamp);
  if (Number.isNaN(at) || nowMs - at > GATE_PROOF_MAX_AGE_MS) reasons.push("expired-7d");
  if (at - nowMs > CLOCK_SKEW_MS) reasons.push("dated-in-the-future");
  if (settingsFolderChanged(refusal, home, env)) reasons.push("settings-folder-changed");
  if (hookFilesChanged(refusal)) reasons.push("hook-file-changed");
  return reasons;
}

interface IssuedWindow {
  issuedAt: number;
  expiresAt: number;
}

interface GroupAccumulator {
  harness: ProbeHarness;
  program: string;
  folder: string;
  latestRefusal: (ProbeContext & { atMs: number }) | null;
  latestFailure: (ProbeContext & { atMs: number }) | null;
}

function indexIssued(records: readonly GateProbeRecord[]): Map<string, IssuedWindow> {
  const map = new Map<string, IssuedWindow>();
  for (const r of records) {
    if (r.event !== "issued") continue;
    const issuedAt = Date.parse(r.issued_at);
    const expiresAt = Date.parse(r.expires_at);
    if (!Number.isNaN(issuedAt) && !Number.isNaN(expiresAt)) {
      map.set(r.code, { issuedAt, expiresAt });
    }
  }
  return map;
}

type EventProbeRecord = Extract<GateProbeRecord, { event: "refused" | "did-not-fire" }>;

function isAcceptedEvent(
  record: EventProbeRecord,
  atMs: number,
  issued: Map<string, IssuedWindow>,
): boolean {
  if (record.event === "did-not-fire") return true;
  const win = issued.get(record.code);
  return !!win && atMs >= win.issuedAt && atMs <= win.expiresAt;
}

function recordToContext(
  record: EventProbeRecord,
  program: string,
  folder: string,
  atMs: number,
): ProbeContext & { atMs: number } {
  return {
    harness: record.harness,
    program,
    folder,
    config_folder: record.config_folder,
    kit_version: record.kit_version,
    timestamp: record.timestamp,
    ...(record.hook_hash ? { hook_hash: record.hook_hash } : {}),
    ...(record.settings_hash ? { settings_hash: record.settings_hash } : {}),
    atMs,
  };
}

function accumulateRecord(
  groups: Map<string, GroupAccumulator>,
  issued: Map<string, IssuedWindow>,
  record: GateProbeRecord,
): void {
  if (record.event !== "refused" && record.event !== "did-not-fire") return;
  const atMs = Date.parse(record.timestamp);
  if (Number.isNaN(atMs) || !isAcceptedEvent(record, atMs, issued)) return;
  const program = record.program?.trim() || "unknown";
  const folder = canonicalFolder(record.folder);
  const key = `${record.harness}\0${program}\0${folder.toLowerCase()}`;
  const group = groups.get(key) ?? {
    harness: record.harness,
    program,
    folder,
    latestRefusal: null,
    latestFailure: null,
  };
  const ctx = recordToContext(record, program, folder, atMs);
  if (record.event === "refused" && (!group.latestRefusal || atMs >= group.latestRefusal.atMs)) {
    group.latestRefusal = ctx;
  } else if (
    record.event === "did-not-fire" &&
    (!group.latestFailure || atMs >= group.latestFailure.atMs)
  ) {
    group.latestFailure = ctx;
  }
  groups.set(key, group);
}

function entryFromGroup(
  group: GroupAccumulator,
  home: string,
  env: HarnessEnv,
  currentKitVersion: string,
  nowMs: number,
): GateProofOverviewEntry {
  const latest =
    group.latestFailure &&
    (!group.latestRefusal || group.latestFailure.atMs >= group.latestRefusal.atMs)
      ? group.latestFailure
      : group.latestRefusal!;
  const configured = isHarnessConfigured(group.harness, group.folder, latest.config_folder);
  if (latest === group.latestFailure) {
    return {
      harness: group.harness,
      program: group.program,
      folder: group.folder,
      config_folder: latest.config_folder,
      status: "did-not-fire",
      works: false,
      configured,
      last_proof_at: group.latestRefusal?.timestamp ?? null,
      last_event_at: latest.timestamp,
      kit_version: latest.kit_version,
      stale_reasons: [],
      summary: "last test command ran without being refused (gate did not fire)",
    };
  }
  const staleReasons = evaluateProofStaleness(latest, { currentKitVersion, home, env, nowMs });
  const proved = staleReasons.length === 0;
  return {
    harness: group.harness,
    program: group.program,
    folder: group.folder,
    config_folder: latest.config_folder,
    status: proved ? "proved" : "stale",
    works: proved,
    configured,
    last_proof_at: latest.timestamp,
    last_event_at: latest.timestamp,
    kit_version: latest.kit_version,
    stale_reasons: staleReasons,
    summary: proved
      ? `gate refused probe on kit ${latest.kit_version}`
      : `proof stale (${staleReasons.join(", ")}); run kit gate-test`,
  };
}

/** Build overview per agent & program; never reports `works` without a fresh recorded refusal. */
export function buildGateProofOverview(
  records: readonly GateProbeRecord[],
  opts: OverviewOptions,
): GateProofOverview {
  const nowMs = opts.nowMs ?? Date.now();
  const home = opts.home ?? homedir();
  const env = opts.env ?? process.env;
  const currentFolder = canonicalFolder(opts.cwd ?? process.cwd());
  const issued = indexIssued(records);
  const groups = new Map<string, GroupAccumulator>();
  for (const r of records) accumulateRecord(groups, issued, r);

  const entries: GateProofOverviewEntry[] = [];
  const seenCurrentHarness = new Set<ProbeHarness>();
  for (const group of groups.values()) {
    const entry = entryFromGroup(group, home, env, opts.currentKitVersion, nowMs);
    entries.push(entry);
    if (sameDirectory(group.folder, currentFolder)) seenCurrentHarness.add(group.harness);
  }

  const currentProgram = detectProbeProgram(env);
  for (const harness of KNOWN_HARNESSES) {
    if (seenCurrentHarness.has(harness)) continue;
    const configFolder = configFolderForHarness(harness, currentFolder, home, env);
    if (!isHarnessConfigured(harness, currentFolder, configFolder)) continue;
    entries.push({
      harness,
      program: currentProgram,
      folder: currentFolder,
      config_folder: configFolder,
      status: "never-proved",
      works: false,
      configured: true,
      last_proof_at: null,
      last_event_at: null,
      kit_version: null,
      stale_reasons: [],
      summary: "configured, not proved: no recorded refusal (run kit gate-test)",
    });
  }

  entries.sort((a, b) =>
    `${a.harness}:${a.program}:${a.folder}`.localeCompare(`${b.harness}:${b.program}:${b.folder}`),
  );
  return {
    generated_at: new Date(nowMs).toISOString(),
    current_folder: currentFolder,
    current_kit_version: opts.currentKitVersion,
    max_age_days: GATE_PROOF_MAX_AGE_DAYS,
    entries,
  };
}

const STATUS_BADGE: Record<GateProofOverviewStatus, string> = {
  proved: "✓ proved",
  stale: "! stale",
  "did-not-fire": "✗ did-not-fire",
  "never-proved": "- never-proved",
};

/** Render a concise plain-text overview per agent and program. */
export function formatGateProofOverview(overview: GateProofOverview): string {
  if (overview.entries.length === 0) {
    return "No gate-fire proofs recorded yet. Run `kit gate-test` to prove your active harness.";
  }
  const lines = [
    `Gate-fire proof overview (kit ${overview.current_kit_version}, max age ${overview.max_age_days}d):`,
  ];
  for (const e of overview.entries) {
    const when = e.last_proof_at ?? "never";
    lines.push(
      `  ${STATUS_BADGE[e.status]}  ${e.harness} (${e.program}) · last proof: ${when}`,
      `    folder: ${e.folder} · settings: ${e.config_folder || "unknown"}`,
      `    ${e.summary}`,
    );
  }
  return lines.join("\n");
}
