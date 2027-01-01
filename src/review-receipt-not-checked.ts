/**
 * Fact-based "not checked" list for pull request review receipts (Proof step 2b).
 *
 * Deterministic (ADR-0001): builds gaps strictly from observed facts across five areas
 * (skipped checks, missing tools, platforms that did not run, gate without fresh proof,
 * and no human review), or explicitly records what could not be observed.
 */
import { sameDirectory, type HarnessEnv } from "./claude-config-home.js";
import type { GateProbeRecord } from "./gate-probe.js";
import { buildGateProofOverview } from "./gate-probe-status.js";
import { checkReachedVerdict, platformCoverage, type CiJob } from "./review-receipt-platforms.js";

export type NotCheckedCategory =
  | "skipped-checks"
  | "missing-tools"
  | "platforms-not-run"
  | "gate-without-fresh-proof"
  | "no-human-review";

export type NotCheckedKind = "gap" | "unobservable";

export interface NotCheckedItem {
  category: NotCheckedCategory;
  kind: NotCheckedKind;
  subject: string;
  detail: string;
}

export interface LocalCheckFact {
  stage: string;
  name: string;
  status: "pass" | "fail" | "warn" | "skip";
  detail: string;
  didNotRun?: boolean;
}

export interface PrReviewFact {
  author: string;
  state: string;
  isBot?: boolean;
}

export interface NotCheckedFactsInput {
  checks: readonly { name: string; status: string; conclusion: string; url: string }[];
  localChecks?: readonly LocalCheckFact[];
  localPlatform?: NodeJS.Platform;
  /** The jobs in the repository's workflows; null when they could not be read. */
  ciJobs?: readonly CiJob[] | null;
  gateProofs?: readonly GateProbeRecord[] | null;
  folder?: string;
  home?: string;
  env?: HarnessEnv;
  kitVersion?: string;
  nowMs?: number;
  reviews?: readonly PrReviewFact[] | null;
  prAuthor?: string | null;
}

const MISSING_TOOL_RE =
  /not installed|missing|unavailable|not found|not run|version mismatch|not on path/i;
/** Review states that set or withdraw a verdict. A plain comment does neither. */
const VERDICT_STATES = new Set(["APPROVED", "CHANGES_REQUESTED", "DISMISSED"]);
const KNOWN_BOTS = new Set([
  "sandstream-kit-reviewer",
  "github-actions",
  "dependabot",
  "renovate",
  "copilot",
]);

function platformLabel(platform: NodeJS.Platform): string {
  if (platform === "darwin") return "macOS";
  if (platform === "win32") return "Windows";
  if (platform === "linux") return "Linux";
  return platform;
}

function collectSkippedChecks(input: NotCheckedFactsInput, out: NotCheckedItem[]): void {
  if (input.checks.length === 0) {
    out.push({
      category: "skipped-checks",
      kind: "unobservable",
      subject: "ci-checks",
      detail: "No CI checks were returned by GitHub; skipped CI checks cannot be observed",
    });
  } else {
    for (const check of input.checks) {
      if (!checkReachedVerdict(check)) {
        out.push({
          category: "skipped-checks",
          kind: "gap",
          subject: check.name,
          detail: `CI check "${check.name}" did not run to completion (${check.conclusion || check.status})`,
        });
      }
    }
  }
  for (const c of input.localChecks ?? []) {
    if (c.status === "skip") {
      out.push({
        category: "skipped-checks",
        kind: "gap",
        subject: `${c.stage}:${c.name}`,
        detail: `Local review check "${c.name}" was skipped: ${c.detail}`,
      });
    }
  }
}

function collectMissingTools(input: NotCheckedFactsInput, out: NotCheckedItem[]): void {
  if (input.localChecks === undefined) {
    out.push({
      category: "missing-tools",
      kind: "unobservable",
      subject: "local-tools",
      detail: "Local review stage details were not captured; missing tools cannot be observed",
    });
    return;
  }
  for (const c of input.localChecks) {
    if (c.didNotRun || (c.status !== "pass" && MISSING_TOOL_RE.test(c.detail))) {
      out.push({
        category: "missing-tools",
        kind: "gap",
        subject: c.name,
        detail: `Tool or check "${c.name}" did not run: ${c.detail}`,
      });
    }
  }
}

function collectMissingPlatforms(input: NotCheckedFactsInput, out: NotCheckedItem[]): void {
  const local = input.localPlatform ?? process.platform;
  if (input.checks.length === 0) {
    out.push({
      category: "platforms-not-run",
      kind: "unobservable",
      subject: "ci-platforms",
      detail: `No CI platform checks were returned; only local ${platformLabel(local)} ran`,
    });
    return;
  }
  const push = (kind: NotCheckedKind, subject: string, detail: string) =>
    out.push({ category: "platforms-not-run", kind, subject, detail });
  if (input.ciJobs === null) {
    push("unobservable", "ci-platforms", "The CI workflow files could not be read");
    return;
  }
  const coverage = platformCoverage(input.checks, input.ciJobs ?? []);
  for (const platform of coverage.missing.map(platformLabel)) {
    push("gap", platform, `${platform} checks did not run in CI`);
  }
  for (const platform of coverage.uncertain.map(platformLabel)) {
    push("unobservable", platform, `The check names do not show whether ${platform} ran in CI`);
  }
  if (coverage.unreadable.length > 0) {
    const jobs = coverage.unreadable.map((label) => `"${label}"`).join(", ");
    push("unobservable", "ci-platforms", `The workflows do not say where these jobs run: ${jobs}`);
  }
}

function collectGateProofGap(input: NotCheckedFactsInput, out: NotCheckedItem[]): void {
  if (input.gateProofs === undefined || input.gateProofs === null) {
    out.push({
      category: "gate-without-fresh-proof",
      kind: "unobservable",
      subject: "gate-proof",
      detail: "Gate-fire proof log was not checked",
    });
    return;
  }
  const gap = (subject: string, detail: string) =>
    out.push({ category: "gate-without-fresh-proof", kind: "gap", subject, detail });
  // The same judgement as `kit gate-test status`, per agent: one agent's proof covers no other.
  const overview = buildGateProofOverview(input.gateProofs, {
    cwd: input.folder,
    home: input.home,
    env: input.env,
    currentKitVersion: input.kitVersion ?? "unknown",
    nowMs: input.nowMs,
  });
  const here = overview.entries.filter((e) => sameDirectory(e.folder, overview.current_folder));
  if (here.length === 0) {
    gap("gate-bash", "No gate-fire proof is recorded for this folder (run `kit gate-test`)");
  }
  for (const entry of here.filter((e) => !e.works)) {
    gap(entry.harness, `${entry.harness} (${entry.program}): ${entry.summary}`);
  }
}

function isBotReviewer(review: PrReviewFact): boolean {
  if (review.isBot) return true;
  const login = review.author.trim().toLowerCase();
  return !login || login.endsWith("[bot]") || KNOWN_BOTS.has(login);
}

function collectHumanReviewGap(input: NotCheckedFactsInput, out: NotCheckedItem[]): void {
  if (input.reviews === undefined || input.reviews === null) {
    out.push({
      category: "no-human-review",
      kind: "unobservable",
      subject: "pr-reviews",
      detail: "GitHub pull request reviews were not returned; human review cannot be observed",
    });
    return;
  }
  const authorLower = input.prAuthor?.trim().toLowerCase() ?? "";
  // GitHub lists reviews oldest first. A later verdict replaces the same person's earlier one.
  const latest = new Map<string, string>();
  for (const review of input.reviews) {
    const login = review.author.trim().toLowerCase();
    if (isBotReviewer(review) || (authorLower && login === authorLower)) continue;
    const state = review.state.toUpperCase();
    if (VERDICT_STATES.has(state)) latest.set(login, state);
  }
  if (![...latest.values()].includes("APPROVED")) {
    out.push({
      category: "no-human-review",
      kind: "gap",
      subject: "human-approval",
      detail: "No human approval is recorded on this pull request",
    });
  }
}

/** Build the deterministic "not checked" list across all five fact areas. */
export function buildNotCheckedList(input: NotCheckedFactsInput): NotCheckedItem[] {
  const out: NotCheckedItem[] = [];
  collectSkippedChecks(input, out);
  collectMissingTools(input, out);
  collectMissingPlatforms(input, out);
  collectGateProofGap(input, out);
  collectHumanReviewGap(input, out);
  return out;
}
