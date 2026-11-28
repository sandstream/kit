/**
 * `enforcement evidence`: what kit can show about the gates beyond "configured".
 *
 * `enforcement gate liveness` answers whether the PreToolUse gates are wired. That is a belief about
 * a settings file, and a model can go round a gate that was only ever configured. This row joins
 * three facts and never reads "pass" from configuration alone:
 *
 *   - wired:    the install gate and the env-write gate are in the settings (liveness).
 *   - refuses:  the negative controls of `kit usage --prove` held just now: kit's own gate code
 *               refuses what it must refuse and allows what it must allow. They run on every
 *               check (about two seconds) and the result is not stored. A stored result would be a
 *               claim in a file that the agent being checked can write, so it would prove nothing.
 *   - bypassed: recent records from the local skip log, plus the detector selected by Git now.
 *   - review:   the local declaration is checked separately from live enforcement.
 *
 * The configured launches are observed on both sides of the controls. A binding uses the
 * verified Node and Kit entrypoint and the recognized wrapper's PATH prefix. The controls
 * invoke that pair directly, without evaluating the settings as shell input.
 *
 * Not built yet: a record of what the gates allowed and blocked in real sessions (`recorded`).
 * Allowed calls are not logged today, and the gates are protected code.
 */
import { isUtf8 } from "node:buffer";
import { lstatSync } from "node:fs";
import { resolve } from "node:path";

import type { GateLiveness } from "./agent-config.js";
import type { GateCommandSource, GateIdentityFacts, GateProofLaunches } from "./gate-identity.js";
import type { SecurityCheckResult } from "./check-security.js";
import { readConfiguredGateIdentity, runBoundGateControls } from "./configured-gate-controls.js";
import type { GitDetectorObservation } from "./git-detector-evidence.js";
import { SKIPPED_COMMITS_LOG } from "./hooks.js";
import { reportedFindingLabels, reportedSourcePosition } from "./reported-source-evidence.js";
import type { LocalReviewGateEvidence } from "./review-gate-local-evidence.js";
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

type BypassObservation = {
  entries: BypassEntry[];
  incomplete?: true;
  reachabilityIncomplete?: true;
  log?: "absent" | "read";
};

export interface EvidenceFacts {
  liveness: Pick<GateLiveness, "installGate" | "envGate" | "everInstalled" | "problems">;
  proof: GateProof | null;
  bypass: BypassObservation;
  gitDetector?: GitDetectorObservation;
  now: number;
  /** Why the controls did not run. */
  refreshNote?: string;
  /** What the wired gate commands resolve to (files read, never run). Absent: not checked. */
  identity?: GateIdentityFacts;
  reviewGate?: LocalReviewGateEvidence;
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

function skippedHookVerdict(entries: BypassEntry[]): SecurityCheckResult {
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
    detail: `${entries.length} commit(s) skipped the hook in the last ${BYPASS_WINDOW_DAYS} days, latest ${sha}`,
    suggestion: `Review the log: cat ${SKIPPED_COMMITS_LOG} | jq .`,
  };
}

function unverified(f: EvidenceFacts): SecurityCheckResult {
  const cannot = f.proof?.inconclusive ?? [];
  const note = f.refreshNote ? ` (${plain(f.refreshNote, 120)})` : "";
  const detail =
    cannot.length > 0 && f.proof
      ? `unverified: ${cannot.length} of ${f.proof.total} negative controls could not run: ${cannot.map((n) => plain(n)).join("; ")}`
      : `unverified: the negative controls did not run${note}. Run \`kit usage --prove\` to see them`;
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
      didNotRun: true,
      ...gateFindings("medium", "enforcement-gate-other-version", sources),
      detail: `the wired gates run kit ${others.map((v) => plain(v, 32)).join(", ")}, not the kit that ran the controls; the controls held (${total} of ${total}) for this kit only`,
      suggestion: "Run `kit agent-config` so the gates and the CLI are the same kit.",
    };
  }
  return null;
}

function bindingVerdict(identity: GateIdentityFacts | undefined): SecurityCheckResult | null {
  const sources = identity?.otherEntrypointSources ?? [];
  if (sources.length > 0) {
    return {
      ...base,
      status: "warn",
      severity: "medium",
      didNotRun: true,
      ...gateFindings("medium", "enforcement-gate-other-entrypoint", sources),
      detail:
        "unverified: a configured gate resolves to a different entrypoint or Node binary than the pair assigned to the controls",
      suggestion: "Run `kit agent-config` so the gates and CLI resolve to the same Kit.",
    };
  }
  if (identity?.proofBinding === "matched") return null;
  return {
    ...base,
    status: "warn",
    didNotRun: true,
    detail: "unverified: could not bind the controls to the configured gate entrypoints",
  };
}

function failedControlVerdict(proof: GateProof | null): SecurityCheckResult | null {
  if (!proof || proof.failed.length === 0) return null;
  const names = proof.failed.map((name) => plain(name)).join("; ");
  return {
    ...base,
    status: "fail",
    severity: "high",
    ...gateFindings(
      "high",
      "enforcement-control-failed",
      proof.failed.map(() => undefined),
    ),
    detail: `${proof.failed.length} of ${proof.total} negative controls did not hold: ${names}`,
    suggestion:
      "Run `kit usage --prove` to see what each control did, and fix the gate before relying on it.",
  };
}

function combineVerdicts(issues: SecurityCheckResult[]): SecurityCheckResult {
  const [first, ...rest] = issues;
  if (rest.length === 0) return first;
  const findingSources = issues.flatMap(({ findingSources }) => findingSources ?? []);
  return {
    ...first,
    severity: issues.find(({ severity }) => severity !== undefined)?.severity,
    detail: issues.map(({ detail }) => detail).join(". "),
    ...(issues.some(({ didNotRun }) => didNotRun) && { didNotRun: true }),
    ...(findingSources.length > 0 && {
      hasFindings: true,
      expectedLocatedFindingCount: issues.reduce(
        (count, row) => count + (row.expectedLocatedFindingCount ?? 0),
        0,
      ),
      expectedReportedFindingCount: issues.reduce(
        (count, row) => count + (row.expectedReportedFindingCount ?? 0),
        0,
      ),
      findingSources,
    }),
  };
}

function heldControlCount(proof: GateProof | null): number | undefined {
  if (!proof || proof.failed.length || proof.inconclusive.length || proof.total <= 0)
    return undefined;
  return proof.total;
}

function bypassCoverageGap(bypass: BypassObservation): SecurityCheckResult | null {
  const details = [];
  if (bypass.incomplete) details.push("could not verify the entire skipped-hook log");
  if (bypass.reachabilityIncomplete)
    details.push("could not verify Git reachability for all records");
  if (details.length === 0) return null;
  return { ...base, status: "warn", didNotRun: true, detail: `unverified: ${details.join(". ")}` };
}

function bypassIssues(f: EvidenceFacts): SecurityCheckResult[] {
  const entries = recentBypass(f.bypass.entries, f.now);
  const findings = entries.length > 0 ? skippedHookVerdict(entries) : null;
  return [findings, bypassCoverageGap(f.bypass)].filter((row) => row !== null);
}

function detectorCoverageGap(detector?: GitDetectorObservation): SecurityCheckResult | null {
  if (detector?.status === "configured" || detector?.status === "not-applicable") return null;
  const detail =
    detector?.status === "missing"
      ? "unverified: the target Git checkout lacks the skipped-hook detector pair"
      : "unverified: could not verify the skipped-hook detector selected by the target Git checkout";
  return { ...base, status: "warn", didNotRun: true, detail };
}

function bypassSummary(f: EvidenceFacts): string {
  if (f.gitDetector?.status === "not-applicable")
    return "Git detector coverage is not applicable here. ";
  const log =
    f.bypass.log === "absent"
      ? "no local bypass log is present"
      : "no recent bypass records were observed in the local log";
  return `Git selects the expected detector pair now; ${log}. `;
}

function proofIssues(f: EvidenceFacts, held: number | undefined): SecurityCheckResult[] {
  const notKit = notKitVerdict(f);
  const failed = failedControlVerdict(f.proof);
  const binding = bindingVerdict(f.identity);
  const issue =
    notKit || failed
      ? null
      : held === undefined
        ? unverified(f)
        : (otherVersionVerdict(f, held) ?? binding);
  const knownMismatch = (held === undefined || notKit) && binding?.hasFindings ? binding : null;
  return [
    notKit,
    failed,
    issue,
    knownMismatch,
    detectorCoverageGap(f.gitDetector),
    ...bypassIssues(f),
  ].filter((row) => row !== null);
}

function judgeLocalControls(f: EvidenceFacts): SecurityCheckResult {
  const l = f.liveness;
  if (!l.everInstalled || !l.installGate || !l.envGate || l.problems.length > 0) {
    const recorded = bypassIssues(f);
    if (l.everInstalled) {
      recorded.push({
        ...base,
        status: "warn",
        didNotRun: true,
        detail:
          "unverified: expected install or env-write gate wiring is missing or incomplete. See enforcement gate liveness",
      });
    }
    if (recorded.length > 0) return combineVerdicts(recorded);
    return {
      ...base,
      status: "skip",
      detail: "Install and env-write gates are not wired here. See enforcement gate liveness",
    };
  }
  const held = heldControlCount(f.proof);
  const issues = proofIssues(f, held);
  if (issues.length > 0) return combineVerdicts(issues);
  return {
    ...base,
    status: "pass",
    detail:
      `configured install and env-write gate entrypoints matched the controls; ${held} of ${held} negative controls held just now; ` +
      bypassSummary(f) +
      (f.proof ? notRunText(f.proof) : "") +
      "Not proven: the harness ran its hooks in a live session, or the settings file stayed unchanged after the proof",
  };
}

function reviewNote(review: LocalReviewGateEvidence): string {
  if (review.status === "declared")
    return "Review gate unverified. Git records the workflow. Authenticated live enforcement requires separate evidence";
  if (review.declarationPresent)
    return "Review gate unverified. Kit could not confirm the local declaration or authenticated live enforcement";
  if (review.status === "absent")
    return "Review gate unverified. No local declaration was observed";
  return "Review gate unverified. The local declaration could not be checked";
}

/** The verdict for one set of facts. Pure. */
export function judgeEvidence(f: EvidenceFacts): SecurityCheckResult {
  const row = judgeLocalControls(f);
  const reviewGate = f.reviewGate;
  if (!reviewGate) return row;
  const localDetail = row.detail.replace(/\.$/, "");
  const observed = {
    ...row,
    reviewGate: { ...reviewGate, enforcement: "unverified" as const },
    detail: `${localDetail}. ${reviewNote(reviewGate)}`,
  };
  if (!reviewGate.declarationPresent) return observed;
  return {
    ...observed,
    status: row.status === "fail" ? "fail" : "warn",
    scanIncomplete: true,
    evidenceStatus: "partial",
  };
}

/** The control, as `kit usage --prove` reports it. */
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
  prove: (root: string, launches?: GateProofLaunches) => GateProof;
  /** What the wired gate commands resolve to. Reads files, runs nothing. */
  identity?: (root: string) => GateIdentityFacts;
  /** False where running processes is not allowed (read-only mode). */
  canRun: () => boolean;
  skipped: (root: string, canRun: boolean) => Promise<BypassObservation>;
  gitDetector?: (root: string) => Promise<GitDetectorObservation>;
  reviewGate?: (root: string) => Promise<LocalReviewGateEvidence>;
}

async function defaultDeps(): Promise<EvidenceDeps> {
  const { gateLiveness } = await import("./agent-config.js");
  const { withUserGates } = await import("./gate-liveness-user.js");
  const { proveFloor, usageProofTarget } = await import("./usage-prove.js");
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  const { observeTargetGitDetector } = await import("./git-detector-evidence.js");
  const { observeLocalReviewGate } = await import("./review-gate-local-evidence.js");
  return {
    now: () => Date.now(),
    liveness: (root) => withUserGates(gateLiveness(root)),
    prove: (root, launches) => classifyControls(proveFloor(root, { launches }).controls),
    identity: (root) => readConfiguredGateIdentity(root, usageProofTarget()),
    canRun: () => !isReadOnlyMode(),
    skipped: (root, canRun) => readSkippedCommits(root, canRun ? undefined : null),
    gitDetector: observeTargetGitDetector,
    reviewGate: observeLocalReviewGate,
  };
}

export async function readSkippedCommits(
  root: string,
  probe?: ReachabilityProbe | null,
): Promise<BypassObservation> {
  const { readRegularFileBytesIfPresent } = await import("./upstream-safe-read.js");
  const { parseSkippedCommits, partitionSkippedCommits, gitReachabilityProbe } =
    await import("./skipped-commits.js");
  const path = resolve(root, SKIPPED_COMMITS_LOG);
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat) return { entries: [], log: "absent" };
  const bytes = readRegularFileBytesIfPresent(path, undefined, stat);
  if (!bytes) return { entries: [], incomplete: true };
  const text = bytes.toString("utf8");
  // The same count as the banner: replays and commits that no ref contains are set aside.
  const entries = parseSkippedCommits(text, { sourceLines: true });
  const effectiveProbe = probe === undefined ? gitReachabilityProbe(root) : (probe ?? undefined);
  const { live, incomplete: reachabilityIncomplete } = partitionSkippedCommits(
    entries,
    effectiveProbe,
  );
  const incomplete =
    !isUtf8(bytes) || entries.length !== text.split("\n").filter((line) => line.trim()).length;
  return {
    entries: live,
    log: "read",
    ...(incomplete && { incomplete: true }),
    ...(reachabilityIncomplete && { reachabilityIncomplete: true }),
  };
}

async function localReviewEvidence(
  root: string,
  canRun: boolean,
  observe?: EvidenceDeps["reviewGate"],
): Promise<LocalReviewGateEvidence | undefined> {
  if (!observe) return undefined;
  const unknown = { status: "unverified", declarationPresent: false } as const;
  if (!canRun) return { ...unknown, reason: "read-only" };
  try {
    return await observe(root);
  } catch {
    return { ...unknown, reason: "observation-unavailable" };
  }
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
  const canRun = d.canRun();
  const controls = wired
    ? runBoundGateControls(root, { read: d.identity, run: d.prove, canRun })
    : { proof: null };
  const [bypass, gitDetector, reviewGate] = await Promise.all([
    d.skipped(root, canRun).catch(() => ({ entries: [], incomplete: true as const })),
    wired && canRun
      ? d.gitDetector?.(root).catch(() => ({ status: "unverified" as const }))
      : undefined,
    localReviewEvidence(root, canRun, d.reviewGate),
  ]);
  return judgeEvidence({ liveness, ...controls, bypass, now: d.now(), gitDetector, reviewGate });
}
