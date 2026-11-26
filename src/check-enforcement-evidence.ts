/**
 * `enforcement evidence`: what kit can show about the gates beyond "configured".
 *
 * `enforcement gate liveness` answers whether the PreToolUse gates are wired. That is a belief about
 * a settings file, and a model can go round a gate that was only ever configured. This row joins
 * three facts and never reads "pass" from configuration alone:
 *
 *   - wired:    the install gate and the env-write gate are in the settings (liveness).
 *   - refuses:  the negative controls of `kit usage prove` held just now: kit's own gate code
 *               refuses what it must refuse and allows what it must allow. They run on every
 *               check (about two seconds) and the result is not stored. A stored result would be a
 *               claim in a file that the agent being checked can write, so it would prove nothing.
 *   - bypassed: no commit skipped the pre-commit hook in the last 14 days (the existing skip log).
 *
 * Deliberately not run: the commands a settings file names. That file is repository content, so
 * executing its commands from `kit check` would run whatever a cloned repository wrote there. The
 * controls run kit's own build instead, and the row says what that leaves unproven.
 *
 * Not built yet: a record of what the gates allowed and blocked in real sessions (`recorded`).
 * Allowed calls are not logged today, and the gates are protected code.
 */
import { resolve } from "node:path";

import type { GateLiveness } from "./agent-config.js";
import type { GateCommandSource, GateIdentityFacts } from "./gate-identity.js";
import type { SecurityCheckResult } from "./check-security.js";
import { SKIPPED_COMMITS_LOG } from "./hooks.js";
import { reportedFindingLabels, reportedSourcePosition } from "./reported-source-evidence.js";
import type { ReachabilityProbe } from "./skipped-commits.js";

const EVIDENCE_CHECK = "enforcement evidence";

const DAY_MS = 86_400_000;
const BYPASS_WINDOW_DAYS = 14;
const SKIPPED_COMMIT_PATTERN = "skipped-commit";

/** The result of one run of the negative controls: counts and names, nothing else. */
export interface GateProof {
  total: number;
  /** Controls that ran and did not hold: the gate let through what it must refuse, or the reverse. */
  failed: string[];
  /** Controls that could not run (git missing): unknown, not failed. */
  inconclusive: string[];
  /** Controls left out because they do not apply here (the sh hook runner is not verified on Windows). */
  notRun: string[];
}

export interface BypassEntry {
  timestamp: string;
  sha: string;
  reason: string;
  /** Physical line in the local log snapshot, when available. */
  sourceLine?: number;
}

export interface EvidenceFacts {
  liveness: Pick<GateLiveness, "installGate" | "envGate" | "everInstalled" | "problems">;
  proof: GateProof | null;
  bypass: { entries: BypassEntry[] };
  now: number;
  /** Why the controls did not run. */
  refreshNote?: string;
  /** What the wired gate commands resolve to (files read, never run). Absent: not checked. */
  identity?: GateIdentityFacts;
}

const base = { category: "governance", name: EVIDENCE_CHECK } as const;

/** Printable ASCII only, one line: a log entry or a name from a file must not forge a verdict line. */
function plain(value: unknown, max = 80): string {
  return String(value)
    .replace(/[^\x20-\x7e]/g, "")
    .slice(0, max);
}

function recentBypass(entries: BypassEntry[], now: number): BypassEntry[] {
  const since = now - BYPASS_WINDOW_DAYS * DAY_MS;
  // An entry whose time cannot be read stays counted: a bypass kit cannot date is not one it can dismiss.
  return entries.filter((e) => {
    const at = Date.parse(e.timestamp);
    return Number.isNaN(at) || at >= since;
  });
}

function skippedHookVerdict(entries: BypassEntry[], total: number): SecurityCheckResult {
  const severity = "medium" as const;
  let located = 0;
  const findingSources = entries.map(({ sourceLine }) => {
    if (sourceLine === undefined) {
      return {
        severity,
        evidence: reportedFindingLabels(SKIPPED_COMMITS_LOG, SKIPPED_COMMIT_PATTERN),
      };
    }
    located++;
    return {
      severity,
      evidence: reportedSourcePosition(SKIPPED_COMMITS_LOG, sourceLine, SKIPPED_COMMIT_PATTERN),
    };
  });
  const sha = plain(entries[entries.length - 1].sha, 200)
    .replace(/[^0-9a-f]/g, "")
    .slice(0, 8);
  return {
    ...base,
    status: "warn",
    severity,
    hasFindings: true,
    expectedLocatedFindingCount: located,
    expectedReportedFindingCount: entries.length - located,
    findingSources,
    detail: `${entries.length} commit(s) skipped the hook in the last ${BYPASS_WINDOW_DAYS} days, latest ${sha}; the gates themselves held (${total} of ${total} controls)`,
    suggestion: `Review the log: cat ${SKIPPED_COMMITS_LOG} | jq .`,
  };
}

function unverified(f: EvidenceFacts): SecurityCheckResult {
  const cannot = f.proof?.inconclusive ?? [];
  const note = f.refreshNote ? ` (${plain(f.refreshNote, 120)})` : "";
  const detail =
    cannot.length > 0 && f.proof
      ? `unverified: ${cannot.length} of ${f.proof.total} negative controls could not run: ${cannot.map((n) => plain(n)).join("; ")}`
      : `unverified: the negative controls did not run${note}. Run \`kit usage prove\` to see them`;
  return { ...base, status: "warn", didNotRun: true, detail };
}

function notRunText(proof: GateProof): string {
  if (proof.notRun.length === 0) return "";
  return `Not run here: ${proof.notRun.map((n) => plain(n)).join("; ")}. `;
}

function gateFindings(
  severity: "medium" | "high",
  pattern: string,
  sources: (GateCommandSource | undefined)[],
) {
  let located = 0;
  const findingSources = sources.map((source) => {
    const line = source?.line;
    if (line !== undefined) located++;
    return {
      severity,
      evidence:
        line === undefined
          ? reportedFindingLabels(source?.file, pattern)
          : reportedSourcePosition(source?.file, line, pattern),
    };
  });
  return {
    hasFindings: true as const,
    expectedLocatedFindingCount: located,
    expectedReportedFindingCount: sources.length - located,
    findingSources,
  };
}

/** A wired gate that is not kit fails the row, whatever the controls showed. */
function notKitVerdict(f: EvidenceFacts): SecurityCheckResult | null {
  const notKit = f.identity?.notKit ?? [];
  if (notKit.length > 0) {
    const first = notKit[0];
    return {
      ...base,
      status: "fail",
      severity: "high",
      ...gateFindings(
        "high",
        "enforcement-gate-not-kit",
        notKit.map((gate) => gate.source),
      ),
      detail: `${notKit.length} wired gate command(s) do not run kit: ${plain(first.target, 160)} (${plain(first.why, 120)}). The negative controls prove kit's gate code, not this command`,
      suggestion: "Run `kit agent-config` to rewire the gates to this kit.",
    };
  }
  return null;
}

/** Gates that run another kit version: the controls proved this kit only. */
function otherVersionVerdict(f: EvidenceFacts, total: number): SecurityCheckResult | null {
  const others = f.identity?.otherVersions ?? [];
  if (others.length > 0) {
    const sources = others.flatMap<GateCommandSource | undefined>(
      (version) => f.identity?.otherVersionSources?.get(version) ?? [undefined],
    );
    return {
      ...base,
      status: "warn",
      severity: "medium",
      ...gateFindings("medium", "enforcement-gate-other-version", sources),
      detail: `the wired gates run kit ${others.map((v) => plain(v, 32)).join(", ")}, not the kit that ran the controls; the controls held (${total} of ${total}) for this kit only`,
      suggestion: "Run `kit agent-config` so the gates and the CLI are the same kit.",
    };
  }
  return null;
}

/** The verdict for one set of facts. Pure. */
export function judgeEvidence(f: EvidenceFacts): SecurityCheckResult {
  const l = f.liveness;
  if (!l.everInstalled || !l.installGate || !l.envGate || l.problems.length > 0) {
    return {
      ...base,
      status: "skip",
      detail:
        "the gates are not wired here, so there is nothing to prove: see enforcement gate liveness",
    };
  }
  const notKitResult = notKitVerdict(f);
  if (notKitResult) return notKitResult;
  if (f.proof && f.proof.failed.length > 0) {
    const names = f.proof.failed.map((n) => plain(n)).join("; ");
    return {
      ...base,
      status: "fail",
      severity: "high",
      ...gateFindings(
        "high",
        "enforcement-control-failed",
        f.proof.failed.map(() => undefined),
      ),
      detail: `${f.proof.failed.length} of ${f.proof.total} negative controls did not hold: ${names}`,
      suggestion:
        "Run `kit usage prove` to see what each control did, and fix the gate before relying on it.",
    };
  }
  if (!f.proof || f.proof.inconclusive.length > 0) return unverified(f);
  const versionResult = otherVersionVerdict(f, f.proof.total);
  if (versionResult) return versionResult;
  const skipped = recentBypass(f.bypass.entries, f.now);
  if (skipped.length > 0) return skippedHookVerdict(skipped, f.proof.total);
  const held = f.proof.total - f.proof.failed.length;
  return {
    ...base,
    status: "pass",
    detail:
      `install gate and env-write gate wired${f.identity ? " to this kit (resolved from files, not run)" : ""}; ${held} of ${f.proof.total} negative controls held just now; ` +
      `no skipped hook in the last ${BYPASS_WINDOW_DAYS} days. ` +
      `${notRunText(f.proof)}` +
      (f.identity
        ? "Not proven: that the kit files the gates resolve to are unmodified, "
        : "Not proven: that the wired commands run kit's gate (the controls ran this kit's own build, and the settings file is never executed), ") +
      "that another tool than Claude Code is gated, or that the settings file was not edited after the proof",
  };
}

/** The control, as `kit usage prove` reports it. */
export interface ControlResult {
  name: string;
  observed: string;
  verdict: string;
  ok: boolean;
}

/**
 * The only reasons for an inconclusive control that say nothing about kit: git could not even start.
 * Any other reason (the hook could not be installed, an unexpected error) is a break in the thing
 * the controls exist to prove, so it counts as a failure; a cause kit does not recognise does too.
 */
const ENVIRONMENTAL = /^inconclusive: git init failed$/;

/** The controls that need a POSIX sh hook runner: kit's pre-commit hook, tried in a throwaway repository. */
const HOOK_CONTROL = /^(pre-commit refuses|and lets a clean commit)/;

/**
 * Sort the controls into failed (ran and did not hold, or kit itself broke), unknown (environment) and
 * not run. On Windows the hook controls are left out and named: the hook is a sh script, a Windows CI run
 * showed the clean-commit control failing there, and whether that is the hook or the runner is not known.
 */
export function classifyControls(
  controls: ControlResult[],
  platform: string = process.platform,
): GateProof {
  const skipHook = platform === "win32";
  const notRun = controls.filter((c) => skipHook && HOOK_CONTROL.test(c.name));
  const ran = controls.filter((c) => !notRun.includes(c));
  const unknown = (c: ControlResult) =>
    c.verdict === "inconclusive" && ENVIRONMENTAL.test(c.observed);
  return {
    total: ran.length,
    failed: ran.filter((c) => !c.ok && !unknown(c)).map((c) => c.name),
    inconclusive: ran.filter(unknown).map((c) => c.name),
    notRun: notRun.map((c) => c.name),
  };
}

export interface EvidenceDeps {
  now: () => number;
  liveness: (root: string) => EvidenceFacts["liveness"];
  /** Run the negative controls. */
  prove: (root: string) => GateProof;
  /** What the wired gate commands resolve to. Reads files, runs nothing. */
  identity?: (root: string) => GateIdentityFacts;
  /** False where running processes is not allowed (read-only mode). */
  canRun: () => boolean;
  skipped: (root: string) => Promise<{ entries: BypassEntry[] }>;
}

async function defaultDeps(): Promise<EvidenceDeps> {
  const { gateLiveness } = await import("./agent-config.js");
  const { proveFloor } = await import("./usage-prove.js");
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  const { gateIdentityFacts } = await import("./gate-identity.js");
  const { getKitVersionSync } = await import("./update-check.js");
  return {
    now: () => Date.now(),
    liveness: (root) => gateLiveness(root),
    prove: (root) => classifyControls(proveFloor(root).controls),
    identity: (root) => gateIdentityFacts(root, getKitVersionSync()),
    canRun: () => !isReadOnlyMode(),
    skipped: readSkippedCommits,
  };
}

export async function readSkippedCommits(
  root: string,
  probe?: ReachabilityProbe,
): Promise<{ entries: BypassEntry[] }> {
  const { readRegularFileIfPresent } = await import("./upstream-safe-read.js");
  const { parseSkippedCommits, partitionSkippedCommits, gitReachabilityProbe } =
    await import("./skipped-commits.js");
  const text = readRegularFileIfPresent(resolve(root, SKIPPED_COMMITS_LOG));
  if (text === null) return { entries: [] };
  // The same count as the banner: replays and commits that no ref contains are set aside.
  const entries = parseSkippedCommits(text, { sourceLines: true });
  const { live } = partitionSkippedCommits(entries, probe ?? gitReachabilityProbe(root));
  return { entries: live };
}

/** The evidence row for a checkout. Runs the controls, never throws. */
export async function checkEnforcementEvidence(
  root: string,
  deps?: EvidenceDeps,
): Promise<SecurityCheckResult> {
  const d = deps ?? (await defaultDeps());
  const liveness = d.liveness(root);
  const wired =
    liveness.everInstalled &&
    liveness.installGate &&
    liveness.envGate &&
    liveness.problems.length === 0;
  let proof: GateProof | null = null;
  let refreshNote: string | undefined;
  if (wired && !d.canRun()) {
    refreshNote = "read-only mode: the controls were not run";
  } else if (wired) {
    try {
      proof = d.prove(root);
    } catch (err) {
      refreshNote = `the controls could not run: ${err instanceof Error ? err.message : String(err)}`;
    }
  }
  const bypass = wired ? await d.skipped(root).catch(() => ({ entries: [] })) : { entries: [] };
  let identity: GateIdentityFacts | undefined;
  try {
    identity = wired && d.identity ? d.identity(root) : undefined;
  } catch {
    identity = undefined; // not checked: the row keeps saying the wired command is unproven
  }
  return judgeEvidence({ liveness, proof, bypass, now: d.now(), refreshNote, identity });
}
