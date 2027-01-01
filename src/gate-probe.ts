/**
 * Gate-fire proof (Proof step 1a): a harmless one-time command `kit gate-test fire <code>` that
 * `gate-bash` ALWAYS refuses and records. If the command actually executes, the gate did NOT fire.
 *
 * Keeps zero imports of `cli.ts`, `node:sqlite`, or `zod` so `dist/gate.js` stays slim.
 */
import { createHash, randomBytes } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { claudeConfigHome, type HarnessEnv } from "./claude-config-home.js";
import { splitHeredocs } from "./install-gate-heredoc.js";
import { kitArguments } from "./install-gate-kit-run.js";
import type { Refusal } from "./install-gate-next-step.js";
import {
  shellSegments,
  shellWords,
  shellWordValue,
  stripRedirections,
} from "./install-gate-words.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import { secureFile } from "./utils/secure-perms.js";

export const GATE_PROBE_CODE_RE = /^kp_[0-9a-f]{32}$/;
const DEFAULT_TTL_SEC = 600;
const MIN_TTL_SEC = 5;
const MAX_TTL_SEC = 3600;
const MENTIONED = /gate-test/i;

export type ProbeHarness =
  "claude-code" | "codex" | "antigravity" | "cursor" | "cline" | "gemini" | "copilot" | "unknown";

export interface ProbeContext {
  harness: ProbeHarness;
  /** Program or host running the agent (e.g. t3-code, vscode, cursor, ghostty, unknown). */
  program?: string;
  folder: string;
  config_folder: string;
  kit_version: string;
  timestamp: string;
  /** SHA-256 fingerprint of active hook files when the event was recorded. */
  hook_hash?: string;
  /** SHA-256 fingerprint of config files in `config_folder` when the event was recorded. */
  settings_hash?: string;
}

export type GateProbeRecord =
  | {
      event: "issued";
      code: string;
      issued_at: string;
      expires_at: string;
      folder: string;
      kit_version: string;
    }
  | ({ event: "refused"; code: string } & ProbeContext)
  | ({ event: "did-not-fire"; code: string } & ProbeContext)
  | { event: "verified"; code: string; timestamp: string };

export interface IssuedGateProbe {
  code: string;
  command: string;
  issued_at: string;
  expires_at: string;
  folder: string;
  kit_version: string;
}

export type GateProofStatus =
  "proved" | "wrong-code" | "expired" | "reused" | "did-not-fire" | "no-refusal";

export interface GateProofResult {
  ok: boolean;
  status: GateProofStatus;
  code: string;
  reason: string;
  refusal?: ProbeContext;
}

export interface ProbeContextInput {
  format?: string;
  payload?: unknown;
  cwd?: string;
  home?: string;
  env?: HarnessEnv;
  kitVersion?: string;
  nowMs?: number;
}

function realFolder(dir: string): string {
  try {
    return realpathSync.native(dir);
  } catch {
    return resolve(dir);
  }
}

function nonEmptyEnv(env: HarnessEnv, key: string): string {
  const raw = env[key];
  return typeof raw === "string" ? raw.trim() : "";
}

function probeCodeInSegment(segment: string): string | null {
  const rawWords = stripRedirections(shellWords(segment));
  if (rawWords.length < 3) return null;
  const words = rawWords.map((w) => shellWordValue(w));
  let start = 0;
  while (start < words.length && /^[A-Za-z_]\w*=/.test(words[start]!)) start++;
  const { argv, unverifiable } = unwrapCommandWrappers(words.slice(start));
  if (unverifiable.length > 0) return null;
  const args = kitArguments(argv);
  // Anything after the code (`--json`) changes nothing: the command still runs, so it is refused.
  if (!args || args.length < 3) return null;
  if (args[0] !== "gate-test" || args[1] !== "fire") return null;
  return GATE_PROBE_CODE_RE.test(args[2]!) ? args[2]! : null;
}

function probeCodeInTexts(texts: readonly string[]): string | null {
  if (!texts.some((text) => MENTIONED.test(text.replace(/["'\\]/g, "")))) return null;
  for (const text of texts) {
    for (const segment of shellSegments(text)) {
      const code = probeCodeInSegment(segment);
      if (code) return code;
    }
  }
  return null;
}

/** Extract the one-time code if `command` invokes kit's exact `gate-test fire <code>`. */
export function parseGateProbeCode(command: string): string | null {
  if (!command) return null;
  const heredocs = splitHeredocs(command);
  return probeCodeInTexts([heredocs.command, ...heredocs.expansions]);
}

/** Refusal for kit's exact gate-fire test command, or null for every other command. Pure. */
export function gateProbeRefusal(
  input: string | { command: string; expansions: string[] },
): Refusal | null {
  const code =
    typeof input === "string"
      ? parseGateProbeCode(input)
      : probeCodeInTexts([input.command, ...input.expansions]);
  if (!code) return null;
  return {
    reason: `gate-fire test command (${code}): refused by gate-bash to prove this hook is active`,
    refusal: "gate-fire proof",
  };
}

const DIRECT_FORMATS = new Set<ProbeHarness>(["cursor", "cline", "gemini", "copilot"]);
const CODEX_ENV = ["CODEX_HOME", "CODEX_THREAD_ID"] as const;
const CLAUDE_ENV = ["CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDECODE"] as const;

function hasAnyEnv(env: HarnessEnv, keys: readonly string[]): boolean {
  return keys.some((key) => nonEmptyEnv(env, key) !== "");
}

function isClaudePayload(call: Record<string, unknown>): boolean {
  return (
    call.hook_event_name === "PreToolUse" &&
    typeof call.permission_mode === "string" &&
    call.turn_id === undefined
  );
}

function detectHarness(format: string, payload: unknown, env: HarnessEnv): ProbeHarness {
  const fmt = format.trim().toLowerCase() as ProbeHarness;
  const call = (payload && typeof payload === "object" ? payload : {}) as Record<string, unknown>;
  if (fmt === "antigravity" || call.toolCall !== undefined) return "antigravity";
  if (DIRECT_FORMATS.has(fmt)) return fmt;
  // The payload names the agent. The environment only hints: a person with separate config folders
  // has both CODEX_HOME and CLAUDE_CONFIG_DIR set for every agent they start.
  if (call.turn_id !== undefined) return "codex";
  if (isClaudePayload(call)) return "claude-code";
  if (hasAnyEnv(env, CODEX_ENV)) return "codex";
  if (hasAnyEnv(env, CLAUDE_ENV)) return "claude-code";
  return "unknown";
}

const REPO_CONFIG_DIRS: Partial<Record<ProbeHarness, readonly string[]>> = {
  cursor: [".cursor"],
  cline: [".clinerules"],
  gemini: [".gemini"],
  copilot: [".github", "hooks"],
};

const CONFIG_FILE_RE = /\.(json|toml|ya?ml|conf|sh|m?js|cmd|ps1)$/i;
const MAX_HASH_BYTES = 262_144;

const TERM_PROGRAM_MAP: Record<string, string> = {
  vscode: "vscode",
  cursor: "cursor",
  apple_terminal: "terminal",
  "iterm.app": "iterm",
  ghostty: "ghostty",
  warpterminal: "warp",
  wezterm: "wezterm",
};

/** Best-effort host program name from environment (pure, never spawns a process). */
export function detectProbeProgram(env: HarnessEnv = process.env): string {
  if (
    nonEmptyEnv(env, "T3_CODE") ||
    nonEmptyEnv(env, "T3_ACP_MCP_NODE") ||
    nonEmptyEnv(env, "T3_THREAD_ID")
  ) {
    return "t3-code";
  }
  if (nonEmptyEnv(env, "CURSOR_AGENT") || nonEmptyEnv(env, "CURSOR_TRACE_ID")) return "cursor";
  const term = nonEmptyEnv(env, "TERM_PROGRAM").toLowerCase();
  if (term) {
    const mapped = TERM_PROGRAM_MAP[term];
    if (mapped) return mapped;
    const clean = term.replace(/[^a-z0-9._-]/g, "").slice(0, 32);
    if (clean) return clean;
  }
  if (nonEmptyEnv(env, "VSCODE_PID") || nonEmptyEnv(env, "VSCODE_IPC_HOOK_CLI")) return "vscode";
  return "unknown";
}

export function configFolderForHarness(
  harness: ProbeHarness,
  folder: string,
  home: string,
  env: HarnessEnv,
): string {
  if (harness === "claude-code") return claudeConfigHome(home, env).dir;
  if (harness === "codex") return nonEmptyEnv(env, "CODEX_HOME") || join(home, ".codex");
  if (harness === "antigravity") {
    const repoAgents = join(folder, ".agents");
    return existsSync(repoAgents) ? repoAgents : join(home, ".gemini", "antigravity");
  }
  const rel = REPO_CONFIG_DIRS[harness];
  return rel ? join(folder, ...rel) : "";
}

function rawHookCandidates(harness: ProbeHarness, folder: string, configFolder: string): string[] {
  const repoFiles: Partial<Record<ProbeHarness, string[]>> = {
    "claude-code": [
      join(folder, ".claude", "settings.json"),
      join(folder, ".claude", "settings.local.json"),
    ],
    codex: [join(folder, ".codex", "hooks.json"), join(folder, ".codex", "config.toml")],
    antigravity: [join(folder, ".agents", "hooks.json")],
  };
  const cfgFiles: Partial<Record<ProbeHarness, string[]>> = {
    "claude-code": ["settings.json"],
    codex: ["hooks.json", "config.toml"],
    antigravity: ["hooks.json"],
    gemini: ["settings.json"],
    cursor: ["hooks.json"],
    cline: ["hooks.json"],
    copilot: ["hooks.json"],
  };
  const list = [...(repoFiles[harness] ?? [])];
  if (configFolder) {
    for (const rel of cfgFiles[harness] ?? []) list.push(join(configFolder, rel));
  }
  return list;
}

function hookFilesForHarness(
  harness: ProbeHarness,
  folder: string,
  configFolder: string,
): string[] {
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const p of rawHookCandidates(harness, folder, configFolder)) {
    const abs = resolve(p);
    const key = abs.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(abs);
    }
  }
  return unique.sort();
}

function hashOptionalFile(hash: ReturnType<typeof createHash>, filePath: string): void {
  hash.update(filePath);
  hash.update("\0");
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const info = fstatSync(fd);
    if (info.isFile() && info.size <= MAX_HASH_BYTES) {
      const content = readFileSync(fd);
      hash.update("file:");
      hash.update(content);
    } else {
      hash.update(`nonregular:${info.size}`);
    }
  } catch {
    hash.update("missing");
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
  hash.update("\0");
}

/** Deterministic SHA-256 fingerprint of the hook file(s) governing `harness` in `folder`. */
export function fingerprintHookFiles(
  harness: ProbeHarness,
  folder: string,
  configFolder: string,
): string {
  const hash = createHash("sha256");
  hash.update(`hooks:${harness}\0`);
  for (const filePath of hookFilesForHarness(harness, folder, configFolder)) {
    hashOptionalFile(hash, filePath);
  }
  return hash.digest("hex");
}

/** Deterministic SHA-256 fingerprint of top-level config files inside `configFolder`. */
export function fingerprintSettingsFolder(configFolder: string): string {
  const hash = createHash("sha256");
  if (!configFolder) return hash.update("settings:none").digest("hex");
  try {
    const names = readdirSync(configFolder)
      .filter((name) => CONFIG_FILE_RE.test(name))
      .sort();
    hash.update(`settings:${names.length}\0`);
    for (const name of names) {
      hashOptionalFile(hash, join(configFolder, name));
    }
  } catch {
    hash.update("settings:absent");
  }
  return hash.digest("hex");
}

export function detectProbeContext(input: ProbeContextInput = {}): ProbeContext {
  const env = input.env ?? process.env;
  const home = input.home ?? homedir();
  const folder = realFolder(input.cwd ?? process.cwd());
  const harness = detectHarness(input.format ?? "", input.payload, env);
  const config_folder = configFolderForHarness(harness, folder, home, env);
  return {
    harness,
    program: detectProbeProgram(env),
    folder,
    config_folder,
    kit_version: input.kitVersion ?? "unknown",
    timestamp: new Date(input.nowMs ?? Date.now()).toISOString(),
    hook_hash: fingerprintHookFiles(harness, folder, config_folder),
    settings_hash: fingerprintSettingsFolder(config_folder),
  };
}

export function defaultGateProofPath(home?: string, env: HarnessEnv = process.env): string {
  const override = nonEmptyEnv(env, "KIT_GATE_PROOF_FILE");
  return override || join(home ?? homedir(), ".kit", "gate-proofs.jsonl");
}

function appendProbeRecord(file: string, record: GateProbeRecord): void {
  mkdirSync(dirname(file), { recursive: true });
  appendFileSync(file, `${JSON.stringify(record)}\n`, { encoding: "utf8", mode: 0o600 });
  secureFile(file);
}

export function readGateProbeRecords(file: string = defaultGateProofPath()): GateProbeRecord[] {
  try {
    return readFileSync(file, "utf8")
      .split(/\r?\n/)
      .filter((line) => line.trim().length > 0)
      .flatMap((line) => {
        try {
          return [JSON.parse(line) as GateProbeRecord];
        } catch {
          return [];
        }
      });
  } catch {
    return [];
  }
}

export function issueGateProbe(
  opts: {
    file?: string;
    cwd?: string;
    home?: string;
    env?: HarnessEnv;
    kitVersion?: string;
    ttlSec?: number;
    nowMs?: number;
  } = {},
): IssuedGateProbe {
  const now = opts.nowMs ?? Date.now();
  const ttl = Math.min(
    MAX_TTL_SEC,
    Math.max(MIN_TTL_SEC, Math.trunc(opts.ttlSec ?? DEFAULT_TTL_SEC)),
  );
  const code = `kp_${randomBytes(16).toString("hex")}`;
  const issued_at = new Date(now).toISOString();
  const expires_at = new Date(now + ttl * 1000).toISOString();
  const folder = realFolder(opts.cwd ?? process.cwd());
  const kit_version = opts.kitVersion ?? "unknown";
  const file = opts.file ?? defaultGateProofPath(opts.home, opts.env);
  appendProbeRecord(file, { event: "issued", code, issued_at, expires_at, folder, kit_version });
  return {
    code,
    command: `kit gate-test fire ${code}`,
    issued_at,
    expires_at,
    folder,
    kit_version,
  };
}

export function recordGateProbeRefusal(
  code: string,
  opts: ProbeContextInput & { file?: string } = {},
): void {
  try {
    const file = opts.file ?? defaultGateProofPath(opts.home, opts.env);
    appendProbeRecord(file, { event: "refused", code, ...detectProbeContext(opts) });
  } catch {
    /* best-effort: recording must never weaken the refusal */
  }
}

/** Record a gate-bash refusal directly from `commands/gate.ts`, resolving kit version lazily. */
export async function recordGateProbeRefusalFromGate(
  command: string,
  format: string,
  payload: unknown,
  reason?: string,
): Promise<void> {
  const code =
    parseGateProbeCode(command) ??
    (reason ? (/\((kp_[0-9a-f]{32})\)/.exec(reason)?.[1] ?? null) : null);
  if (!code) return;
  let kitVersion = "unknown";
  try {
    const { getKitVersionSync } = await import("./update-check.js");
    kitVersion = getKitVersionSync();
  } catch {
    /* best-effort */
  }
  recordGateProbeRefusal(code, { format, payload, cwd: process.cwd(), kitVersion });
}

export function recordGateProbeDidNotFire(
  code: string,
  opts: ProbeContextInput & { file?: string } = {},
): void {
  try {
    const file = opts.file ?? defaultGateProofPath(opts.home, opts.env);
    appendProbeRecord(file, { event: "did-not-fire", code, ...detectProbeContext(opts) });
  } catch {
    /* best-effort: the command still reports failure and exits non-zero */
  }
}

function failProof(code: string, status: GateProofStatus, reason: string): GateProofResult {
  return { ok: false, status, code, reason };
}

function findMatchingRefusal(
  records: readonly GateProbeRecord[],
  code: string,
  issuedAt: number,
  expiresAt: number,
): ProbeContext | null {
  for (const r of records) {
    if (r.event !== "refused" || r.code !== code) continue;
    const at = Date.parse(r.timestamp);
    if (!Number.isNaN(at) && at >= issuedAt && at <= expiresAt) {
      const { harness, folder, config_folder, kit_version, timestamp } = r;
      return { harness, folder, config_folder, kit_version, timestamp };
    }
  }
  return null;
}

/** Pure proof verdict: accepts ONLY a recorded refusal for an issued, unexpired, unused code. */
export function verifyGateProof(
  records: readonly GateProbeRecord[],
  code: string,
  nowMs: number = Date.now(),
): GateProofResult {
  if (!GATE_PROBE_CODE_RE.test(code)) {
    return failProof(code, "wrong-code", "invalid gate-test code format");
  }
  const issued = records.find((r) => r.event === "issued" && r.code === code);
  if (!issued || issued.event !== "issued") {
    return failProof(code, "wrong-code", "no issued gate-test challenge matches this code");
  }
  if (records.some((r) => r.event === "verified" && r.code === code)) {
    return failProof(code, "reused", "this one-time code was already used");
  }
  const issuedAt = Date.parse(issued.issued_at);
  const expiresAt = Date.parse(issued.expires_at);
  if (Number.isNaN(issuedAt) || Number.isNaN(expiresAt) || nowMs > expiresAt) {
    return failProof(code, "expired", "this one-time code has expired");
  }
  if (records.some((r) => r.event === "did-not-fire" && r.code === code)) {
    return failProof(
      code,
      "did-not-fire",
      "the gate did not fire: the test command ran without being refused",
    );
  }
  const refusal = findMatchingRefusal(records, code, issuedAt, expiresAt);
  if (!refusal) {
    return failProof(code, "no-refusal", "no recorded gate-bash refusal for this code");
  }
  return {
    ok: true,
    status: "proved",
    code,
    reason: `gate-bash refused ${code} in ${refusal.harness}`,
    refusal,
  };
}

/** Verify a one-time code and mark it consumed on success so it cannot be reused as proof. */
export function verifyAndConsumeGateProof(
  code: string,
  opts: { file?: string; home?: string; env?: HarnessEnv; nowMs?: number } = {},
): GateProofResult {
  const file = opts.file ?? defaultGateProofPath(opts.home, opts.env);
  const now = opts.nowMs ?? Date.now();
  const verdict = verifyGateProof(readGateProbeRecords(file), code, now);
  if (verdict.ok) {
    appendProbeRecord(file, { event: "verified", code, timestamp: new Date(now).toISOString() });
  }
  return verdict;
}
