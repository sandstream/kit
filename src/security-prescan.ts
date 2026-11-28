/**
 * Multi-repo security prescan.
 *
 * `kit security prescan <path>` walks every git-repo under <path> and
 * produces a baseline-snapshot of cross-cutting security signals. Output:
 * `~/.kit/prescans/<timestamp>.jsonl` (raw findings) +
 * `<timestamp>-summary.md` (operator-facing rollup).
 *
 * Designed as the "first day onboarding" sweep — new operator points
 * kit at their `~/projects/` (or whatever root), gets one document
 * describing every actionable security gap across every repo.
 *
 * Default bundle (fast, ~30s for 10 repos):
 *   - secret-leak       gitleaks full history (delegated to gitleaks CLI)
 *   - gitignore-holes   missing .env* / *.pem / id_rsa / *.bak patterns
 *   - tracked-secrets   git ls-files matches secret-file patterns
 *   - branch-protection gh api repos/{owner}/{repo}/branches/main/protection
 *   - public-private    gh api repos/{owner}/{repo} --jq .private
 *
 * --deep adds:
 *   - npm-audit-high    npm audit --audit-level=high per repo with package.json
 *   - bumblebee         delegate to kit's existing supply-chain scanner
 *   - audit-gap         repos with [governance] but empty .kit-audit.jsonl
 *   - workflow-drift    repos missing .github/workflows/kit-security.yml
 *
 * Every check is BEST-EFFORT: missing tool (gitleaks not installed, gh not
 * authed, etc.) emits a "skipped" finding instead of failing the whole sweep.
 */

import { type AirGapRefusal, localAirGapRefusal } from "./airgap/local-posture.js";
import { readFile, writeFile, mkdir, readdir, access } from "node:fs/promises";
import { join } from "node:path";
import { homedir } from "node:os";
import { randomUUID } from "node:crypto";
import { exec } from "./utils/exec.js";
import { scannerRecord, type ScannerEvidenceStatus } from "./check-scanner-evidence.js";
import type { FindingSource } from "./reported-source-evidence.js";
import {
  checkBumblebee,
  checkBumblebeeCatalogStale,
  prepareBumblebee,
  type PreparedBumblebee,
} from "./security-prescan-bumblebee.js";
import { runGitleaksPrescan } from "./security-prescan-gitleaks.js";
import { checkNpmAudit } from "./security-prescan-npm-audit.js";
import {
  readPrescanReportPair,
  writePrescanReportPair,
  type BumblebeePrescanCoverageWitness,
  type NpmPrescanCoverageWitness,
  type PrescanCoverageWitness,
} from "./security-prescan-coverage-io.js";

export { diffReports, renderDiff, type PrescanDiff } from "./security-prescan-diff.js";

const PRESCAN_DIR = join(homedir(), ".kit", "prescans");

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface PrescanFinding {
  timestamp: string;
  repo: string;
  category: string;
  severity: Severity;
  detail: string;
  remediation?: string;
  hasFindings?: true;
  findingSources?: FindingSource[];
  expectedReportedFindingCount?: number;
  evidenceStatus?: ScannerEvidenceStatus;
  didNotRun?: true;
}

/**
 * A prescan check is the smallest extensibility unit. Built-in checks live
 * in `BUILTIN_CHECKS`; callers (or future plugins) can pass additional
 * `extraChecks` via `PrescanOptions.checks` to extend the registry without
 * forking kit.
 *
 * Contract:
 * - `name` is a unique kebab-case slug. Used by --only / --skip filters.
 * - `tier === "deep"` checks only run when opts.deep is true.
 * - `scope === "global"` runs once for the whole prescan; "per-repo" runs
 *   per discovered repo. Global checks receive the prescan root as `repo`.
 * - `ctx.bumblebeeInstall` is set ONLY for deep mode + after the install
 *   succeeded. Checks that depend on it must defensively check for null.
 */
export interface PrescanCheckContext {
  bumblebeeInstall?: PreparedBumblebee | null;
  /** The prescan root can prohibit a registry audit in every discovered repo. */
  npmAuditRefusal?: AirGapRefusal;
}

export interface PrescanCheck {
  name: string;
  tier: "default" | "deep";
  scope: "per-repo" | "global";
  run: (repo: string, ctx: PrescanCheckContext) => Promise<PrescanFinding[]>;
}

export interface PrescanOptions {
  /** Root path to walk. Required. */
  root: string;
  /** Include --deep checks (npm-audit, bumblebee, audit-gap, workflow-drift). */
  deep?: boolean;
  /** Write report to disk. Default true; set false in tests. */
  persist?: boolean;
  /** Max repo-depth from root (default 4). */
  maxDepth?: number;
  /** Override report dir (test injection). */
  outDir?: string;
  /** Repo-path substrings to skip (e.g. third-party clones like "convex-backend"). */
  exclude?: string[];
  /**
   * Subset of check-names to run (whitelist). If unset, run all registered
   * checks. Mutually exclusive with `skipChecks` in practice — both can be
   * provided, only and skip stack (only first, then skip from the only-set).
   */
  onlyChecks?: string[];
  /** Check-names to omit. Applied AFTER onlyChecks. */
  skipChecks?: string[];
  /**
   * Additional checks beyond the built-in registry. Useful for plugins or
   * tests; built-in checks always run first (subject to filtering).
   */
  extraChecks?: PrescanCheck[];
}

export interface PrescanReport {
  startedAt: string;
  finishedAt: string;
  root: string;
  repoCount: number;
  findings: PrescanFinding[];
  gitleaksCoverage?: PrescanCoverageWitness[];
  npmAuditCoverage?: NpmPrescanCoverageWitness[];
  bumblebeeCoverage?: BumblebeePrescanCoverageWitness[];
  readGap?: "partial" | "malformed";
  reportPath?: string;
  summaryPath?: string;
  coveragePath?: string;
}

async function pathExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Walk <root> looking for git repos. Skips node_modules / dist / .git /
 * obvious build dirs. Returns absolute paths of every .git directory's
 * parent (= the repo root).
 */
async function findRepos(root: string, maxDepth: number): Promise<string[]> {
  const repos: string[] = [];
  const SKIP_DIRS = new Set([
    "node_modules",
    ".git",
    "dist",
    "build",
    ".next",
    ".turbo",
    "out",
    "coverage",
    ".cache",
    ".venv",
    "venv",
    "__pycache__",
  ]);
  async function walk(dir: string, depth: number): Promise<void> {
    if (depth > maxDepth) return;
    // Is dir itself a repo? Check for .git as dir or file (worktrees).
    if (await pathExists(join(dir, ".git"))) {
      repos.push(dir);
      return; // don't recurse into a repo
    }
    let entries: Array<{ name: string; isDirectory(): boolean }>;
    try {
      entries = (await readdir(dir, {
        withFileTypes: true,
        encoding: "utf-8",
      })) as unknown as Array<{ name: string; isDirectory(): boolean }>;
    } catch {
      return;
    }
    for (const ent of entries) {
      if (!ent.isDirectory()) continue;
      const name = String(ent.name);
      if (name.startsWith(".") && name !== ".git") continue;
      if (SKIP_DIRS.has(name)) continue;
      await walk(join(dir, name), depth + 1);
    }
  }
  await walk(root, 0);
  return repos;
}

async function gitOriginHttpsUrl(repo: string): Promise<{ owner: string; name: string } | null> {
  try {
    const { stdout } = await exec("git", ["-C", repo, "config", "--get", "remote.origin.url"], {
      timeout: 5000,
    });
    const url = stdout.trim();
    // git@github.com:owner/repo.git  OR  https://github.com/owner/repo(.git)?
    const m = url.match(/[:/]([^/]+)\/([^/]+?)(?:\.git)?$/);
    if (m && m[1] && m[2]) return { owner: m[1], name: m[2] };
    return null;
  } catch {
    return null;
  }
}

function finding(
  repo: string,
  category: string,
  severity: Severity,
  detail: string,
  remediation?: string,
): PrescanFinding {
  return {
    timestamp: new Date().toISOString(),
    repo,
    category,
    severity,
    detail,
    remediation,
  };
}

// ── Check: gitignore holes ─────────────────────────────────────────────────

const REQUIRED_GITIGNORE = [
  ".env",
  ".env.local",
  ".env.*.local",
  ".env.*.backup",
  "*.prod-backup",
  "*.pem",
  "id_rsa",
  ".kit/elevation.json",
];

async function checkGitignoreHoles(repo: string): Promise<PrescanFinding[]> {
  const path = join(repo, ".gitignore");
  let text: string;
  try {
    text = await readFile(path, "utf-8");
  } catch {
    return [
      finding(
        repo,
        "gitignore-missing",
        "high",
        "no .gitignore in repo root",
        "add .gitignore with at least: .env*, *.pem, id_rsa",
      ),
    ];
  }
  const lines = text.split("\n").map((l) => l.trim());
  const missing = REQUIRED_GITIGNORE.filter((p) => !lines.includes(p));
  if (missing.length === 0) return [];
  return [
    finding(
      repo,
      "gitignore-holes",
      "medium",
      `missing ${missing.length} secret-leak patterns: ${missing.join(", ")}`,
      `append to .gitignore: ${missing.join(" ")}`,
    ),
  ];
}

// ── Check: tracked secret-shaped files ─────────────────────────────────────

async function checkTrackedSecretFiles(repo: string): Promise<PrescanFinding[]> {
  try {
    const { stdout } = await exec("git", ["-C", repo, "ls-files"], {
      timeout: 15000,
      maxBuffer: 20_000_000,
    });
    const tracked = stdout.split("\n");
    const matches = tracked
      .filter((f) => /(?:^|\/)\.env(?:\.|$)|\.pem$|\.key$|id_rsa$|\.prod-backup$|\.bak$/.test(f))
      .filter(
        (f) =>
          // Allowlist anything that looks like a template / example / sample / patch / dist,
          // and node-modules / vendor / fixtures / third-party demo folders.
          !/\.(template|example|sample|dist|tmpl|patch|stub|mock|spec)$/.test(f) &&
          !/(?:^|\/)(node_modules|vendor|__tests__|tests?|fixtures?|demos?|private-demos?|examples?|samples?)\//.test(
            f,
          ),
      );
    if (matches.length === 0) return [];
    return [
      finding(
        repo,
        "tracked-secret-files",
        "critical",
        `${matches.length} tracked file(s) match secret-file pattern: ${matches.join(", ")}`,
        `git rm --cached <file> ; add to .gitignore ; rotate any leaked credential`,
      ),
    ];
  } catch {
    return [];
  }
}

// ── Check: gitleaks ────────────────────────────────────────────────────────

async function checkSecretLeakage(repo: string) {
  const result = await runGitleaksPrescan(repo);
  const rows: PrescanFinding[] = [];
  if (result.findingSources.length) {
    rows.push({
      ...finding(
        repo,
        "secret-leak",
        "critical",
        "gitleaks reported leaks (see report)",
        "review the reported locations and revoke or rotate any exposed credentials",
      ),
      hasFindings: true,
      findingSources: result.findingSources,
      expectedReportedFindingCount: result.findingSources.length,
      evidenceStatus: result.status,
    });
  }
  if ("reason" in result) {
    rows.push({
      ...finding(
        repo,
        result.missingTool ? "secret-leak-skipped" : "secret-leak-incomplete",
        result.missingTool ? "info" : "high",
        `Gitleaks coverage unverified: ${result.reason}`,
        result.missingTool
          ? "install gitleaks and rerun the scan"
          : "rerun Gitleaks and verify coverage",
      ),
      didNotRun: true,
      evidenceStatus: result.status,
    });
  }
  return { rows, witness: result.comparisonWitness };
}

// ── Check: branch protection + public/private (via gh CLI) ────────────────

async function checkGitHubMeta(repo: string): Promise<PrescanFinding[]> {
  const remote = await gitOriginHttpsUrl(repo);
  if (!remote) return [];
  const findings: PrescanFinding[] = [];
  try {
    const { stdout } = await exec(
      "gh",
      ["api", `repos/${remote.owner}/${remote.name}`, "--jq", ".private,.default_branch"],
      {
        timeout: 10_000,
      },
    );
    const [isPrivateStr, defaultBranch] = stdout.trim().split("\n");
    const isPrivate = isPrivateStr === "true";
    const branch = defaultBranch || "main";
    if (!isPrivate) {
      findings.push(
        finding(
          repo,
          "repo-public",
          "high",
          `repository is PUBLIC (${remote.owner}/${remote.name}) — any leaked credential in history is world-visible`,
          "consider whether truly intended; for private code, switch via Settings → Visibility",
        ),
      );
    }
    // Branch protection
    try {
      await exec(
        "gh",
        ["api", `repos/${remote.owner}/${remote.name}/branches/${branch}/protection`],
        {
          timeout: 10_000,
        },
      );
    } catch (err) {
      const e = err as { stderr?: string };
      if ((e.stderr ?? "").includes("404")) {
        findings.push(
          finding(
            repo,
            "branch-unprotected",
            "medium",
            `branch '${branch}' has no protection rules`,
            `Settings → Branches → Add protection rule for ${branch}`,
          ),
        );
      }
    }
  } catch {
    findings.push(
      finding(
        repo,
        "gh-skipped",
        "info",
        `gh CLI not authed or repo not on github.com — skipping repo meta`,
        "run: gh auth login",
      ),
    );
  }
  return findings;
}

// ── Deep check: workflow drift ─────────────────────────────────────────────

async function checkWorkflowDrift(repo: string): Promise<PrescanFinding[]> {
  if (!(await pathExists(join(repo, ".github", "workflows")))) return [];
  const expectedFiles = ["kit-security.yml", "security.yml"];
  for (const f of expectedFiles) {
    if (await pathExists(join(repo, ".github", "workflows", f))) return [];
  }
  return [
    finding(
      repo,
      "workflow-drift",
      "low",
      "no kit-security workflow in .github/workflows/",
      "copy templates/github/kit-security.yml from kit",
    ),
  ];
}

// ── Deep check: audit-log gap ──────────────────────────────────────────────

async function checkAuditGap(repo: string): Promise<PrescanFinding[]> {
  const kitToml = await pathExists(join(repo, ".kit.toml"));
  if (!kitToml) return [];
  const auditFile = join(repo, ".kit-audit.jsonl");
  if (!(await pathExists(auditFile))) {
    return [
      finding(
        repo,
        "audit-gap",
        "info",
        "kit governance configured but .kit-audit.jsonl missing",
        "run any kit sensitive op to bootstrap; verify [governance.audit].enabled = true",
      ),
    ];
  }
  return [];
}

// ── Built-in check registry ────────────────────────────────────────────────

/**
 * Built-in checks. New checks should be added here; external plugins can
 * pass additional checks via `PrescanOptions.extraChecks`.
 */
const GITLEAKS_CHECK: PrescanCheck = {
  name: "secret-leak",
  tier: "default",
  scope: "per-repo",
  run: async (repo) => (await checkSecretLeakage(repo)).rows,
};

const NPM_AUDIT_CHECK: PrescanCheck = {
  name: "npm-audit",
  tier: "deep",
  scope: "per-repo",
  run: async (repo, ctx) => (await checkNpmAudit(repo, ctx.npmAuditRefusal)).rows,
};

const BUMBLEBEE_CHECK: PrescanCheck = {
  name: "bumblebee",
  tier: "deep",
  scope: "per-repo",
  run: async (repo, ctx) =>
    ctx.bumblebeeInstall ? (await checkBumblebee(repo, ctx.bumblebeeInstall)).rows : [],
};

export const BUILTIN_CHECKS: PrescanCheck[] = [
  {
    name: "gitignore-holes",
    tier: "default",
    scope: "per-repo",
    run: (repo) => checkGitignoreHoles(repo),
  },
  {
    name: "tracked-secret-files",
    tier: "default",
    scope: "per-repo",
    run: (repo) => checkTrackedSecretFiles(repo),
  },
  GITLEAKS_CHECK,
  { name: "github-meta", tier: "default", scope: "per-repo", run: (repo) => checkGitHubMeta(repo) },
  NPM_AUDIT_CHECK,
  {
    name: "workflow-drift",
    tier: "deep",
    scope: "per-repo",
    run: (repo) => checkWorkflowDrift(repo),
  },
  { name: "audit-gap", tier: "deep", scope: "per-repo", run: (repo) => checkAuditGap(repo) },
  {
    name: "bumblebee-catalog-stale",
    tier: "deep",
    scope: "global",
    run: async (root, ctx) =>
      ctx.bumblebeeInstall ? await checkBumblebeeCatalogStale(ctx.bumblebeeInstall, root) : [],
  },
  BUMBLEBEE_CHECK,
];

/**
 * Apply --only / --skip filters AFTER tier-filtering.
 */
function selectChecks(
  all: PrescanCheck[],
  deep: boolean,
  only?: string[],
  skip?: string[],
): PrescanCheck[] {
  const inTier = all.filter((c) => deep || c.tier !== "deep");
  const onlySet = only && only.length > 0 ? new Set(only) : null;
  const skipSet = skip && skip.length > 0 ? new Set(skip) : new Set<string>();
  return inTier.filter((c) => (onlySet === null || onlySet.has(c.name)) && !skipSet.has(c.name));
}

// ── Main entry point ───────────────────────────────────────────────────────

type Coverage = {
  gitleaks: PrescanCoverageWitness[];
  npmAudit: NpmPrescanCoverageWitness[];
  bumblebee: BumblebeePrescanCoverageWitness[];
};

async function runRepoPrescan(
  repo: string,
  checks: PrescanCheck[],
  ctx: PrescanCheckContext,
  findings: PrescanFinding[],
  coverage: Coverage,
): Promise<void> {
  for (const check of checks) {
    if (check === GITLEAKS_CHECK) {
      const { rows, witness } = await checkSecretLeakage(repo);
      findings.push(...rows);
      if (witness) coverage.gitleaks.push({ repo, ...witness });
    } else if (check === NPM_AUDIT_CHECK) {
      const { rows, witness } = await checkNpmAudit(repo, ctx.npmAuditRefusal);
      findings.push(...rows);
      if (witness) coverage.npmAudit.push(witness);
    } else if (check === BUMBLEBEE_CHECK && ctx.bumblebeeInstall) {
      const { rows, witness } = await checkBumblebee(repo, ctx.bumblebeeInstall);
      findings.push(...rows);
      if (witness) coverage.bumblebee.push(witness);
    } else {
      findings.push(...(await check.run(repo, ctx)));
    }
  }
}

async function persistPrescanPair(
  report: PrescanReport,
  outDir: string,
  stamp: string,
): Promise<void> {
  const reportPath = join(outDir, `${stamp}.jsonl`);
  const summaryPath = join(outDir, `${stamp}-summary.md`);
  const jsonl = report.findings.map((f) => JSON.stringify(f)).join("\n") + "\n";
  const coveragePath = await writePrescanReportPair(
    reportPath,
    jsonl,
    report.gitleaksCoverage ?? [],
    report.finishedAt,
    {
      startedAt: report.startedAt,
      npmAudit: report.npmAuditCoverage,
      bumblebee: report.bumblebeeCoverage,
    },
  );
  await writeFile(summaryPath, renderSummary(report), { encoding: "utf-8", mode: 0o600 });
  report.reportPath = reportPath;
  report.summaryPath = summaryPath;
  if (coveragePath) report.coveragePath = coveragePath;
}

async function persistPrescan(report: PrescanReport, outDir: string): Promise<void> {
  await mkdir(outDir, { recursive: true, mode: 0o700 });
  const stamp = report.startedAt.replace(/[:.]/g, "-");
  try {
    await persistPrescanPair(report, outDir, stamp);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    await persistPrescanPair(report, outDir, `${stamp}-${randomUUID()}`);
  }
}

async function preparePrescanChecks(
  root: string,
  repos: string[],
  checks: PrescanCheck[],
  findings: PrescanFinding[],
): Promise<PrescanCheckContext> {
  const usesBumblebee = checks.some(
    ({ name }) => name === "bumblebee" || name === "bumblebee-catalog-stale",
  );
  const usesNpm = checks.includes(NPM_AUDIT_CHECK);
  const refusal = usesBumblebee || usesNpm ? localAirGapRefusal(root) : undefined;
  const bumblebeeInstall = usesBumblebee
    ? await prepareBumblebee(root, findings, {
        allowDownload: !refusal && !repos.some((repo) => repo !== root && localAirGapRefusal(repo)),
      })
    : null;
  return { bumblebeeInstall, npmAuditRefusal: usesNpm ? refusal : undefined };
}

export async function runPrescan(opts: PrescanOptions): Promise<PrescanReport> {
  const startedAt = new Date().toISOString();
  const allRepos = await findRepos(opts.root, opts.maxDepth ?? 4);
  const excludes = opts.exclude ?? [];
  const repos =
    excludes.length === 0 ? allRepos : allRepos.filter((r) => !excludes.some((p) => r.includes(p)));
  const findings: PrescanFinding[] = [];
  const coverage: Coverage = { gitleaks: [], npmAudit: [], bumblebee: [] };

  const checks = selectChecks(
    [...BUILTIN_CHECKS, ...(opts.extraChecks ?? [])],
    Boolean(opts.deep),
    opts.onlyChecks,
    opts.skipChecks,
  );
  const ctx = await preparePrescanChecks(opts.root, repos, checks, findings);
  const globalChecks = checks.filter((c) => c.scope === "global");
  const perRepoChecks = checks.filter((c) => c.scope === "per-repo");

  // Globals first (e.g. bumblebee-catalog-stale): they may influence later
  // per-repo decisions, and they're typically O(1) rather than O(repos).
  for (const check of globalChecks) {
    findings.push(...(await check.run(opts.root, ctx)));
  }

  for (const repo of repos) {
    await runRepoPrescan(repo, perRepoChecks, ctx, findings, coverage);
  }

  const finishedAt = new Date().toISOString();
  const report: PrescanReport = {
    startedAt,
    finishedAt,
    root: opts.root,
    repoCount: repos.length,
    findings,
    ...(coverage.gitleaks.length && { gitleaksCoverage: coverage.gitleaks }),
    ...(coverage.npmAudit.length && { npmAuditCoverage: coverage.npmAudit }),
    ...(coverage.bumblebee.length && { bumblebeeCoverage: coverage.bumblebee }),
  };

  if (opts.persist !== false) {
    await persistPrescan(report, opts.outDir ?? PRESCAN_DIR);
  }

  return report;
}

export function renderSummary(report: PrescanReport): string {
  const sevOrder: Severity[] = ["critical", "high", "medium", "low", "info"];
  const bySev = new Map<Severity, PrescanFinding[]>();
  for (const f of report.findings) {
    const arr = bySev.get(f.severity) ?? [];
    arr.push(f);
    bySev.set(f.severity, arr);
  }
  const lines: string[] = [];
  lines.push(`# kit prescan report`);
  lines.push("");
  lines.push(`- **Root**: \`${report.root}\``);
  lines.push(`- **Started**: ${report.startedAt}`);
  lines.push(`- **Finished**: ${report.finishedAt}`);
  lines.push(`- **Repos scanned**: ${report.repoCount}`);
  lines.push(`- **Total findings**: ${report.findings.length}`);
  lines.push("");
  for (const sev of sevOrder) {
    const arr = bySev.get(sev) ?? [];
    if (arr.length === 0) continue;
    lines.push(`## ${sev.toUpperCase()} (${arr.length})`);
    lines.push("");
    for (const f of arr) {
      lines.push(`### ${f.repo} — ${f.category}`);
      lines.push(`${f.detail}`);
      if (f.remediation) lines.push(`> **Fix**: ${f.remediation}`);
      lines.push("");
    }
  }
  if (report.findings.length === 0) {
    lines.push(`## All clean`);
    lines.push("");
    lines.push("No findings across all scanned repos. Re-run periodically to detect drift.");
  }
  return lines.join("\n");
}

const SAVED_SEVERITIES = new Set(["info", "low", "medium", "high", "critical"]);

function isSavedFinding(value: unknown): value is PrescanFinding {
  return (
    scannerRecord(value) &&
    typeof value.timestamp === "string" &&
    typeof value.repo === "string" &&
    typeof value.category === "string" &&
    typeof value.severity === "string" &&
    SAVED_SEVERITIES.has(value.severity) &&
    typeof value.detail === "string"
  );
}

function readFindings(bytes: Buffer): Pick<PrescanReport, "findings" | "readGap"> {
  const findings: PrescanFinding[] = [];
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let invalid = false;
  for (let start = 0; start < bytes.length;) {
    const newline = bytes.indexOf(10, start);
    const end = newline === -1 ? bytes.length : newline;
    const line = bytes.subarray(start, end);
    start = end + 1;
    try {
      const text = decoder.decode(line).trim();
      if (!text) continue;
      const value: unknown = JSON.parse(text);
      if (isSavedFinding(value)) findings.push(value);
      else invalid = true;
    } catch {
      invalid = true;
    }
  }
  const readGap = invalid ? (findings.length ? "partial" : "malformed") : undefined;
  return { findings, ...(readGap && { readGap }) };
}

export async function loadReport(jsonlPath: string): Promise<PrescanReport> {
  const pair = await readPrescanReportPair(jsonlPath);
  const saved = readFindings(pair.bytes);
  const report: PrescanReport = {
    startedAt: saved.findings[0]?.timestamp ?? "",
    finishedAt: saved.findings.at(-1)?.timestamp ?? "",
    root: "",
    repoCount: new Set(saved.findings.map((f) => f.repo)).size,
    ...saved,
  };
  if (saved.readGap || pair.coverageStatus !== "verified") return report;
  report.startedAt = pair.startedAt;
  report.finishedAt = pair.observedAt;
  if (pair.coverage.length) report.gitleaksCoverage = pair.coverage;
  if (pair.npmAudit) report.npmAuditCoverage = pair.npmAudit;
  if (pair.bumblebee) report.bumblebeeCoverage = pair.bumblebee;
  return report;
}
