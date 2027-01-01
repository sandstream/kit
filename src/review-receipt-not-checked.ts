/**
 * Fact-based "not checked" list for pull request review receipts (Proof step 2b).
 *
 * Deterministic (ADR-0001): builds gaps strictly from observed facts across five areas
 * (skipped checks, missing tools, platforms that did not run, gate without fresh proof,
 * and no human review), or explicitly records what could not be observed.
 */
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { sameDirectory } from "./claude-config-home.js";
import type { GateProbeRecord } from "./gate-probe.js";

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
  expectedPlatforms?: readonly NodeJS.Platform[];
  gateProofs?: readonly GateProbeRecord[] | null;
  folder?: string;
  kitVersion?: string;
  nowMs?: number;
  reviews?: readonly PrReviewFact[] | null;
  prAuthor?: string | null;
}

const PROOF_MAX_AGE_MS = 7 * 86_400_000;
const MISSING_TOOL_RE =
  /not installed|missing|unavailable|not found|not run|version mismatch|not on path/i;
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

function canonicalFolder(dir: string): string {
  try {
    return realpathSync.native(dir);
  } catch {
    return resolve(dir);
  }
}

/** Detect expected CI OS platforms from `.github/workflows/*.yml` (pure file reads). */
export function detectExpectedPlatforms(root: string): NodeJS.Platform[] {
  const wfDir = join(root, ".github", "workflows");
  const found = new Set<NodeJS.Platform>();
  try {
    for (const file of readdirSync(wfDir).sort()) {
      if (!/\.ya?ml$/i.test(file)) continue;
      const text = readFileSync(join(wfDir, file), "utf8");
      if (/runs-on:\s*.*(?:ubuntu|linux)/i.test(text)) found.add("linux");
      if (/runs-on:\s*.*macos/i.test(text)) found.add("darwin");
      if (/runs-on:\s*.*windows/i.test(text)) found.add("win32");
    }
  } catch {
    return [];
  }
  const order: NodeJS.Platform[] = ["linux", "darwin", "win32"];
  return order.filter((p) => found.has(p));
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
      if (
        check.conclusion === "SKIPPED" ||
        check.conclusion === "NEUTRAL" ||
        (check.status && check.status !== "COMPLETED" && check.conclusion !== "SUCCESS")
      ) {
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

function platformsObservedInCi(checks: NotCheckedFactsInput["checks"]): Set<NodeJS.Platform> {
  const ran = new Set<NodeJS.Platform>();
  for (const check of checks) {
    const completed =
      check.conclusion === "SUCCESS" ||
      check.conclusion === "FAILURE" ||
      check.conclusion === "ACTION_REQUIRED";
    if (!completed) continue;
    if (/\b(linux|ubuntu)\b/i.test(check.name)) ran.add("linux");
    if (/\bwin(dows)?\b/i.test(check.name)) ran.add("win32");
    if (/\b(mac ?os|darwin)\b/i.test(check.name)) ran.add("darwin");
  }
  return ran;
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
  const targets = input.expectedPlatforms ?? [];
  if (targets.length === 0) return;
  const ran = platformsObservedInCi(input.checks);
  for (const platform of targets) {
    if (!ran.has(platform)) {
      const label = platformLabel(platform);
      out.push({
        category: "platforms-not-run",
        kind: "gap",
        subject: label,
        detail: `${label} checks did not run in CI`,
      });
    }
  }
}

function indexIssuedWindows(
  proofs: readonly GateProbeRecord[],
): Map<string, { issuedAt: number; expiresAt: number }> {
  const issued = new Map<string, { issuedAt: number; expiresAt: number }>();
  for (const r of proofs) {
    if (r.event !== "issued") continue;
    const issuedAt = Date.parse(r.issued_at);
    const expiresAt = Date.parse(r.expires_at);
    if (!Number.isNaN(issuedAt) && !Number.isNaN(expiresAt)) {
      issued.set(r.code, { issuedAt, expiresAt });
    }
  }
  return issued;
}

interface FolderProofSummary {
  latestRefusalMs: number;
  latestFailureMs: number;
  latestVersion: string;
}

function summarizeFolderProofs(
  proofs: readonly GateProbeRecord[],
  targetFolder: string | null,
): FolderProofSummary {
  const issued = indexIssuedWindows(proofs);
  const summary: FolderProofSummary = {
    latestRefusalMs: -1,
    latestFailureMs: -1,
    latestVersion: "",
  };
  for (const r of proofs) {
    if (r.event !== "refused" && r.event !== "did-not-fire") continue;
    if (targetFolder && !sameDirectory(r.folder, targetFolder)) continue;
    const at = Date.parse(r.timestamp);
    if (Number.isNaN(at)) continue;
    if (r.event === "did-not-fire") {
      summary.latestFailureMs = Math.max(summary.latestFailureMs, at);
      continue;
    }
    const win = issued.get(r.code);
    if (win && at >= win.issuedAt && at <= win.expiresAt && at > summary.latestRefusalMs) {
      summary.latestRefusalMs = at;
      summary.latestVersion = r.kit_version;
    }
  }
  return summary;
}

function gateProofGapDetail(
  summary: FolderProofSummary,
  nowMs: number,
  kitVersion?: string,
): string | null {
  if (summary.latestRefusalMs < 0) {
    return "No gate-fire proof is recorded for this folder (run `kit gate-test`)";
  }
  if (summary.latestFailureMs >= summary.latestRefusalMs) {
    return "Latest gate-fire test command ran without being refused";
  }
  if (nowMs - summary.latestRefusalMs > PROOF_MAX_AGE_MS) {
    return "Last gate-fire proof is older than 7 days (stale)";
  }
  if (kitVersion && summary.latestVersion !== kitVersion) {
    return `Last gate-fire proof was recorded on kit ${summary.latestVersion}, not ${kitVersion}`;
  }
  return null;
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
  const targetFolder = input.folder ? canonicalFolder(input.folder) : null;
  const summary = summarizeFolderProofs(input.gateProofs, targetFolder);
  const detail = gateProofGapDetail(summary, input.nowMs ?? Date.now(), input.kitVersion);
  if (detail) {
    out.push({ category: "gate-without-fresh-proof", kind: "gap", subject: "gate-bash", detail });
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
  const hasHumanApproval = input.reviews.some((r) => {
    if (r.state.toUpperCase() !== "APPROVED") return false;
    if (isBotReviewer(r)) return false;
    return !authorLower || r.author.trim().toLowerCase() !== authorLower;
  });
  if (!hasHumanApproval) {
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
