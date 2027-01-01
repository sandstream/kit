/**
 * `kit review` — meta-runner: check + design + standards + ADR + skill discipline in one shot.
 * Convenient single-command gate for AI agents and PR checks.
 *
 * collectReview is the structured core: it runs every stage's shared gate
 * (check-run, design, standards-run, adr, skill-run) and returns one ReviewReport.
 * cmdReview is a renderer on top; the MCP `kit_review` tool serializes the
 * same report — the computeCheckVerdict pattern, so the CLI and MCP surfaces
 * can never diverge on what a review runs or what "green" means.
 *
 * Pure read: no PAL sync, attestation, hints, or scanner self-heal — those are
 * `kit check`'s own CLI extras. `kit review` is the gate, not the fixer.
 */
import { existsSync, readFileSync } from "node:fs";
import { stat } from "node:fs/promises";
import { resolve } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag, flagValue, envTruthy } from "../utils/flags.js";
import { loadConfig, type kitConfig } from "../config.js";
import { KIT_FILE } from "../cli-shared.js";
import { withGovernance } from "../governance-middleware.js";
import { runCheckGate, checkRunToJsonChecks } from "../check-run.js";
import { runStandardsGate } from "../standards-run.js";
import { runDesignGate } from "./design.js";
import { runAdrGate } from "./adr.js";
import { runSkillGate } from "../skill-run.js";
import type { JsonCheck } from "../cli-checks-shared.js";
import type { GateOpts } from "../security-types.js";
import {
  captureReviewSnapshot,
  defaultReadCommand,
  prepareReviewReceipt,
  recordReviewGate,
  recoverReviewReceipt,
  resolveReviewInterruption,
  verifyReviewReceiptFile,
  writeReviewReceipt,
  type ReviewSnapshot,
} from "../review-receipt-io.js";
import { beginReviewTransaction, type ReviewTransaction } from "../review-receipt-transaction.js";
import { isReadOnlyMode, refuseWrite } from "../read-only-mode.js";
import { redactSecrets } from "../utils/redactSecrets.js";
import { cmdReviewCompare } from "../review-compare.js";
import { cmdReviewGate } from "./review-gate.js";
import { cmdReviewReceiptPage } from "../review-receipt-page.js";
import { renderPrBlockers } from "../review-pr-blockers.js";

export type ReviewStageName = "check" | "design" | "standards" | "adr" | "skill";

export interface ReviewStageReport {
  stage: ReviewStageName;
  /** The stage gate's own verdict — authoritative. Findings are presentation:
   *  a stage can be red on a warn-level row (e.g. an outdated hook), so do not
   *  re-derive ok from finding statuses. */
  ok: boolean;
  summary: { pass: number; fail: number; warn: number; skip: number };
  findings: JsonCheck[];
}

export interface ReviewReport {
  ok: boolean;
  /** The stages that are NOT ok — for a precise "red because: …" message. */
  failed: ReviewStageName[];
  stages: ReviewStageReport[];
}

export const REVIEW_STAGES: readonly ReviewStageName[] = [
  "check",
  "design",
  "standards",
  "adr",
  "skill",
];

export interface CollectReviewOptions {
  cwd?: string;
  /** Preloaded config for the check stage (the CLI already has one for governance). */
  config?: kitConfig;
  /** Fail (not warn) on net-new design/standards findings and setup gaps (CI posture). */
  enforce?: boolean;
  /** Fail (not warn) on untested files — `--enforce-tests`. */
  enforceTests?: boolean;
  /** Security gate posture (lenient / fail-on-warning) for the check stage. */
  gate?: GateOpts;
  /** Run only these stages (canonical order is kept regardless of input order).
   *  THE scoped, read-only path: an agent iterating on standards findings runs
   *  `stages: ["standards"]` in seconds instead of paying the full audit's
   *  security scan per loop — and it survives kit_standards' 6.0 removal.
   *  Undefined ⇒ every stage. */
  stages?: ReviewStageName[];
  /** Standards-stage scope (general | specific | plugins | platform | <language>),
   *  passed through to the standards gate — parity with `kit standards --category`. */
  category?: string;
}

function summarize(findings: JsonCheck[]): ReviewStageReport["summary"] {
  const summary = { pass: 0, fail: 0, warn: 0, skip: 0 };
  for (const f of findings) summary[f.status]++;
  return summary;
}

function stageReport(
  stage: ReviewStageName,
  ok: boolean,
  findings: JsonCheck[],
): ReviewStageReport {
  return { stage, ok, summary: summarize(findings), findings };
}

/** ADR gate result → review findings (one row per live violation/gap, or one summary row). */
function adrFindings(adr: Awaited<ReturnType<typeof runAdrGate>>): JsonCheck[] {
  if (adr.adrCount === 0) {
    return [
      {
        name: "adr",
        status: "skip",
        detail: "no ADRs found in docs/adr or docs/decisions",
        category: "adr",
      },
    ];
  }
  if (adr.enforcedCount === 0 && adr.violations.length === 0 && adr.gaps.length === 0) {
    return [
      {
        name: "adr",
        status: "skip",
        detail: `${adr.adrCount} ADR(s), none carries an enforce block — documented, not enforced`,
        category: "adr",
      },
    ];
  }
  const rows: JsonCheck[] = [
    ...adr.violations.map((v) => ({
      name: v.adrId,
      status: "fail" as const,
      detail: `${v.file}:${v.line} ${v.message}`,
      category: "adr",
    })),
    ...adr.gaps.map((v) => ({
      name: v.adrId,
      status: "warn" as const,
      detail: `${v.file}:${v.line} ${v.message} (unprovable)`,
      category: "adr",
    })),
  ];
  if (rows.length === 0) {
    rows.push({
      name: "adr",
      status: "pass",
      detail:
        `${adr.enforcedCount} enforced ADR(s) — no new violations` +
        (adr.suppressed ? ` (${adr.suppressed} baselined)` : ""),
      category: "adr",
    });
  }
  return rows;
}

async function reviewDirectory(cwd = process.cwd()): Promise<string> {
  const root = resolve(cwd);
  const info = await stat(root).catch((error: unknown) => {
    throw new Error(
      `Cannot review directory "${root}": ${error instanceof Error ? error.message : String(error)}`,
    );
  });
  if (!info.isDirectory()) throw new Error(`Cannot review directory "${root}": not a directory`);
  return root;
}

/**
 * Run the requested review stages (default: all five) and return the structured
 * report. Read-only; stages run in the order the CLI always ran them
 * (check → design → standards → adr → skill) regardless of the input order. The report
 * covers exactly the stages that ran — a scoped run's `ok` says nothing about
 * the stages it skipped, and the `stages` array shows the scope honestly.
 */
export async function collectReview(opts: CollectReviewOptions = {}): Promise<ReviewReport> {
  const cwd = await reviewDirectory(opts.cwd);
  const wanted = new Set<ReviewStageName>(opts.stages ?? REVIEW_STAGES);
  const stages: ReviewStageReport[] = [];

  if (wanted.has("check")) {
    const check = await runCheckGate({
      cwd,
      config: opts.config,
      enforceTests: opts.enforceTests,
      gate: opts.gate,
    });
    stages.push(stageReport("check", check.ok, checkRunToJsonChecks(check)));
  }
  if (wanted.has("design")) {
    const design = await runDesignGate({ cwd, enforce: opts.enforce });
    stages.push(stageReport("design", design.ok, design.checks));
  }
  if (wanted.has("standards")) {
    const standards = await runStandardsGate({
      cwd,
      enforce: opts.enforce,
      category: opts.category,
    });
    stages.push(stageReport("standards", standards.ok, standards.checks));
  }
  if (wanted.has("adr")) {
    const adr = await runAdrGate(cwd);
    stages.push(stageReport("adr", adr.ok, adrFindings(adr)));
  }
  if (wanted.has("skill")) {
    // Module discipline over every SKILL.md the repo ships. A repo with no skills skips
    // honestly; a repo with one gets a verdict instead of the silence this stage replaces.
    const skill = runSkillGate(cwd);
    stages.push(stageReport("skill", skill.ok, skill.checks));
  }

  const failed = stages.filter((s) => !s.ok).map((s) => s.stage);
  return { ok: failed.length === 0, failed, stages };
}

const ICON: Record<JsonCheck["status"], string> = {
  pass: `${c.green}✓${c.reset}`,
  fail: `${c.red}✗${c.reset}`,
  warn: `${c.yellow}!${c.reset}`,
  skip: `${c.dim}-${c.reset}`,
};

function selectReviewStages(value: string | undefined): ReviewStageName[] | undefined {
  if (!value) return undefined;
  const parsed = value
    .split(",")
    .map((stage) => stage.trim())
    .filter(Boolean);
  const bad = parsed.filter((stage) => !REVIEW_STAGES.includes(stage as ReviewStageName));
  if (bad.length)
    throw new Error(`unknown stage(s): ${bad.join(", ")}  (valid: ${REVIEW_STAGES.join(", ")})`);
  return parsed as ReviewStageName[];
}

function resolveExpectedKeyArg(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("BEGIN PUBLIC KEY") || !existsSync(trimmed)) return trimmed;
  const content = readFileSync(trimmed, "utf8").trim();
  if (content.startsWith("{")) {
    try {
      const parsed = JSON.parse(content) as { publicKey?: unknown };
      if (typeof parsed.publicKey === "string") return parsed.publicKey;
    } catch {
      /* treat as raw text */
    }
  }
  return content;
}

async function verifyReceiptCommand(cwd: string): Promise<boolean> {
  try {
    const fileArg =
      process.argv[4] && !process.argv[4].startsWith("-") ? process.argv[4] : undefined;
    const expectedKey = resolveExpectedKeyArg(flagValue(process.argv, "--key"));
    const result = await verifyReviewReceiptFile(cwd, fileArg, defaultReadCommand, {
      offline: hasFlag(process.argv, "--offline"),
      pin: hasFlag(process.argv, "--pin"),
      expectedKey,
    });
    console.log(`${result.ok ? "✓" : "✗"} ${result.reason}`);
    return result.ok;
  } catch (error) {
    console.error(`✗ ${error instanceof Error ? error.message : String(error)}`);
    return false;
  }
}

async function recoverReceiptCommand(cwd: string): Promise<boolean> {
  const config = await loadConfig(resolve(cwd, KIT_FILE));
  try {
    return await withGovernance(
      config,
      { operation: "review", operationType: "write", metadata: {} },
      async () => {
        const result = await recoverReviewReceipt(
          cwd,
          hasFlag(process.argv, "--confirm-stopped"),
          defaultReadCommand,
          {
            interruptionReview: flagValue(process.argv, "--interruption-review"),
            acknowledgeUnknown: hasFlag(process.argv, "--acknowledge-unknown"),
          },
        );
        console.log(result);
        return true;
      },
    );
  } catch (error) {
    console.error(
      `✗ Review recovery failed: ${error instanceof Error ? error.message : String(error)}`,
    );
    return false;
  }
}

async function resolveInterruptionCommand(cwd: string): Promise<boolean> {
  const config = await loadConfig(resolve(cwd, KIT_FILE));
  try {
    return await withGovernance(
      config,
      { operation: "review", operationType: "write", metadata: {} },
      async () => {
        const result = await resolveReviewInterruption(
          cwd,
          process.argv[4] ?? "",
          flagValue(process.argv, "--interruption-review"),
          hasFlag(process.argv, "--acknowledge-unknown"),
        );
        console.log(result);
        return true;
      },
    );
  } catch (error) {
    console.error(
      `✗ Review assessment failed: ${error instanceof Error ? error.message : String(error)}`,
    );
    return false;
  }
}

function incompatibleReceiptOptions(
  receiptMode: boolean,
  stages: string | undefined,
  category: string | undefined,
): boolean {
  return receiptMode && (!!stages || !!category || hasFlag(process.argv, "--lenient"));
}

function misplacedRecoveryFlag(): string | null {
  if (hasFlag(process.argv, "--confirm-stopped")) {
    return "--confirm-stopped requires review recover-receipt";
  }
  if (hasFlag(process.argv, "--interruption-review")) {
    return "--interruption-review requires review recover-receipt";
  }
  if (hasFlag(process.argv, "--acknowledge-unknown")) {
    return "--acknowledge-unknown requires review recovery or interruption assessment";
  }
  return null;
}

function specialReviewCommand(cwd: string): Promise<boolean> | undefined {
  switch (process.argv[3]) {
    case "verify-receipt":
      return verifyReceiptCommand(cwd);
    case "recover-receipt":
      return recoverReceiptCommand(cwd);
    case "resolve-interruption":
      return resolveInterruptionCommand(cwd);
    case "compare":
      return cmdReviewCompare(cwd);
    case "gate":
      return cmdReviewGate(process.argv, { cwd });
    case "receipt-page":
      return cmdReviewReceiptPage(cwd, process.argv);
  }
}

export async function cmdReview(): Promise<boolean> {
  const cwd = await reviewDirectory();
  const special = specialReviewCommand(cwd);
  if (special) return special;
  const flagError = misplacedRecoveryFlag();
  if (flagError) {
    console.error(flagError);
    return false;
  }
  const receiptMode = hasFlag(process.argv, "--receipt");
  const jsonMode = receiptMode || hasFlag(process.argv, "--json");
  const enforce = receiptMode || hasFlag(process.argv, "--enforce");
  const enforceTests = receiptMode || hasFlag(process.argv, "--enforce-tests");
  const lenient =
    !receiptMode && (hasFlag(process.argv, "--lenient") || envTruthy(process.env.KIT_CI_LENIENT));
  const failOnWarning =
    receiptMode ||
    hasFlag(process.argv, "--fail-on-warning") ||
    hasFlag(process.argv, "--strict") ||
    envTruthy(process.env.KIT_CI_STRICT);
  // --stages check,standards — scoped run (same semantics as the MCP tool's
  // `stages` param). An unknown name is a refusal, not a silent full run.
  const stagesFlag = flagValue(process.argv, "--stages");
  let stages: ReviewStageName[] | undefined;
  try {
    stages = selectReviewStages(stagesFlag);
  } catch (error) {
    console.error(`✗ ${error instanceof Error ? error.message : String(error)}`);
    return false;
  }
  const category = flagValue(process.argv, "--category");
  if (incompatibleReceiptOptions(receiptMode, stagesFlag, category)) {
    console.error(
      "✗ --receipt requires a full review and cannot use --stages, --category, or --lenient",
    );
    return false;
  }
  const config = await loadConfig(resolve(cwd, KIT_FILE));

  return withGovernance(
    config,
    { operation: "review", operationType: receiptMode ? "write" : "read", metadata: {} },
    () =>
      runGovernedReview({
        cwd,
        config,
        receiptMode,
        jsonMode,
        enforce,
        enforceTests,
        lenient,
        failOnWarning,
        stages,
        category,
      }),
  );
}

interface GovernedReviewOptions {
  cwd: string;
  config: kitConfig;
  receiptMode: boolean;
  jsonMode: boolean;
  enforce: boolean;
  enforceTests: boolean;
  lenient: boolean;
  failOnWarning: boolean;
  stages: ReviewStageName[] | undefined;
  category: string | undefined;
}

async function runGovernedReview(options: GovernedReviewOptions): Promise<boolean> {
  const {
    cwd,
    config,
    receiptMode,
    jsonMode,
    enforce,
    enforceTests,
    lenient,
    failOnWarning,
    stages,
    category,
  } = options;
  let snapshot: ReviewSnapshot | undefined;
  let transaction: ReviewTransaction | undefined;
  if (receiptMode) {
    if (isReadOnlyMode()) {
      const refusal = await refuseWrite("review-receipt", {}, { cwd });
      console.error(refusal.reason);
      return false;
    }
    try {
      snapshot = captureReviewSnapshot(cwd);
      transaction = beginReviewTransaction(snapshot.root, defaultReadCommand);
      await prepareReviewReceipt(snapshot, transaction);
    } catch (error) {
      console.error(
        `✗ Review receipt failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      return false;
    }
  }
  const prBlockersMode = !receiptMode && hasFlag(process.argv, "--pr-blockers");
  if (!jsonMode && !prBlockersMode) {
    console.log(`${c.bold}kit review${c.reset} — full repo audit\n`);
  }
  const report = await collectReview({
    cwd,
    config,
    enforce,
    enforceTests,
    gate: { lenient, failOnWarning },
    stages,
    category,
  });

  if (prBlockersMode) return renderPrBlockers(report, jsonMode);

  if (jsonMode) return renderJsonReview(cwd, report, receiptMode, snapshot, transaction);

  return renderTextReview(report);
}

async function renderJsonReview(
  cwd: string,
  report: ReviewReport,
  receiptMode: boolean,
  snapshot: ReviewSnapshot | undefined,
  transaction: ReviewTransaction | undefined,
): Promise<boolean> {
  const output = JSON.stringify(report, null, 2) + "\n";
  if (receiptMode) {
    try {
      if (!snapshot || !transaction) throw new Error("review transaction is missing");
      const gate = {
        command: "kit review --receipt",
        exitCode: report.ok ? 0 : 1,
        stdout: output,
        stderr: "",
        failures: report.stages
          .filter((stage) => !stage.ok)
          .flatMap((stage) => {
            const findings = stage.findings
              .filter((finding) => finding.status === "fail" || finding.status === "warn")
              .map(
                (finding) => `${stage.stage}: ${finding.name}: ${redactSecrets(finding.detail)}`,
              );
            return findings.length > 0 ? findings : [`${stage.stage}: gate failed`];
          }),
      };
      await recordReviewGate(snapshot, transaction, gate);
      process.stdout.write(output);
      const localChecks = report.stages.flatMap((stage) =>
        stage.findings.map((f) => ({
          stage: stage.stage,
          name: f.name,
          status: f.status,
          detail: redactSecrets(f.detail),
          didNotRun: f.didNotRun === true || f.scanIncomplete === true,
        })),
      );
      const { path, receipt } = await writeReviewReceipt(cwd, gate, {
        snapshot,
        transaction,
        localChecks,
      });
      console.error(`Review receipt: ${path}`);
      for (const issue of receipt.evidence_issues) console.error(`✗ ${issue}`);
      return receipt.evidence_issues.length === 0;
    } catch (error) {
      console.error(
        `✗ Review receipt failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      return false;
    }
  }
  process.stdout.write(output);
  return report.ok;
}

function renderTextReview(report: ReviewReport): boolean {
  for (const stage of report.stages) {
    console.log(`${c.bold}=== ${stage.stage} ===${c.reset}`);
    for (const f of stage.findings) {
      console.log(`  ${ICON[f.status]} ${f.name}  ${c.dim}${f.detail}${c.reset}`);
      if (f.files) for (const file of f.files) console.log(`      ${c.dim}- ${file}${c.reset}`);
    }
    const s = stage.summary;
    const verdict = stage.ok ? `${c.green}✓ ok${c.reset}` : `${c.red}✗ failed${c.reset}`;
    console.log(
      `  ${verdict} ${c.dim}(${s.pass} pass · ${s.fail} fail · ${s.warn} warn · ${s.skip} skip)${c.reset}\n`,
    );
  }

  console.log(
    `${c.bold}${
      report.ok
        ? `${c.green}✓ review passed`
        : `${c.red}✗ review failed — ${report.failed.join(", ")}`
    }${c.reset}`,
  );
  return report.ok;
}
