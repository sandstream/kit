/**
 * kit check — the collection core shared by `kit check` (CLI), the MCP `kit_check`
 * tool, and `kit review`'s check stage (review-run.ts). The verdict rule already
 * lives in one place (check-verdict.ts); this hoists the other half — WHICH checks
 * run, in what order, with which baseline handling — so the surfaces can't drift
 * apart on collection either (same parity discipline as standards-run.ts).
 *
 * Pure collection: no printing, no auto-install/self-heal, no PAL sync,
 * no attestation — those are `kit check`'s own CLI extras and stay in
 * commands/check.ts. Callers with a progress UI pass `step` to wrap each
 * dimension (the CLI's spinner); everyone else gets a plain run.
 */
import { resolve } from "node:path";
import { loadConfig, type kitConfig } from "./config.js";
import { KIT_FILE } from "./cli-shared.js";
import { checkTools, type ToolStatus } from "./check-tools.js";
import { checkServices, type ServiceStatus } from "./check-services.js";
import { checkSecrets, type SecretStatus } from "./check-secrets.js";
import { resolveAirGap } from "./airgap/config.js";
import { checkSkills, type SkillCheckResult } from "./check-skills.js";
import {
  checkHooks,
  hookCheckStatus,
  isGitRepository,
  type HookCheckResult,
} from "./check-hooks.js";
import { checkWebSearch, type WebSearchStatus } from "./check-web-search.js";
import { checkSecurity, type SecurityCheckResult, type GateOpts } from "./check-security.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { checkSecurityWithProjects, clientExposureExtras } from "./check-projects.js";
import { checkLockFiles, type LockCheckResult } from "./check-lock.js";
import { checkTests, type TestCheckResult } from "./check-tests.js";
import { checkDeploy, type DeployCheckResult } from "./check-deploy.js";
import { tagWithDeployed } from "./deployed-exposure.js";
import { checkRuntimes } from "./check-runtimes.js";
import { checkGlobalPackages } from "./check-global-packages.js";
import { checkMiseLatest } from "./check-mise-latest.js";
import { checkRuntimeInstalls } from "./check-installs.js";
import { checkUpstream, upstreamToJsonChecks, type UpstreamCheckRow } from "./check-upstream.js";
import { loadBaselineForGate, baselineGet, BASELINE_FILE } from "./baseline.js";
import { computeCheckVerdict, type CheckVerdict } from "./check-verdict.js";
import type { JsonCheck } from "./cli-checks-shared.js";

export interface CheckRunResult {
  ok: boolean;
  verdict: CheckVerdict;
  tools: ToolStatus[];
  services: ServiceStatus[];
  secrets: { templateExists: boolean | null; keys: SecretStatus[] };
  skills: SkillCheckResult[];
  hooks: HookCheckResult[];
  webSearch: WebSearchStatus | null;
  deploy: DeployCheckResult[];
  security: SecurityCheckResult[];
  tests: TestCheckResult[];
  locks: LockCheckResult[];
  /** Empty unless `upstream` was selected: it is opt-in and never part of the verdict. */
  upstream: UpstreamCheckRow[];
  /**
   * Non-null when the run was narrowed with `--category`: the dimensions that were
   * actually run. `ok` is then a verdict over THOSE ONLY — every consumer that
   * reports a verdict must say so, or a partial green reads as a full one.
   */
  scope: CheckCategory[] | null;
}

/**
 * The dimensions `runCheckGate` can run, and the accepted values of
 * `kit check --category`. `security` was documented (and shipped in kit's own
 * generated CLAUDE.md, in example pre-commit hooks, and in a CI workflow) long
 * before anything parsed it — the flag was read by no one and the full check ran.
 */
export const CHECK_CATEGORIES = [
  "tools",
  "services",
  "secrets",
  "skills",
  "hooks",
  "web",
  "deploy",
  "security",
  "locks",
  "tests",
  "upstream",
] as const;

/**
 * Dimensions that run only when named in `--category`. A default check stays offline and its
 * verdict does not move because a new dimension exists.
 */
const OPT_IN_CATEGORIES: readonly CheckCategory[] = ["upstream"];

export type CheckCategory = (typeof CHECK_CATEGORIES)[number];

export function isCheckCategory(value: string): value is CheckCategory {
  return (CHECK_CATEGORIES as readonly string[]).includes(value);
}

/**
 * Parse a `--category` value into dimensions. Accepts a comma-separated list.
 *
 * Returns `{ categories }` on success, or `{ invalid }` naming every unrecognised
 * value — the caller reports and exits. An unrecognised category must never fall
 * back to a full run: that is exactly the silent no-op this flag used to be.
 * `undefined` in (flag absent) means a full run, expressed as `categories:
 * undefined`.
 */
export function parseCategoryFlag(
  raw: string | undefined,
):
  | { categories: CheckCategory[] | undefined; invalid?: undefined }
  | { categories?: undefined; invalid: string[] } {
  if (raw === undefined) return { categories: undefined };
  const requested = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (requested.length === 0) return { invalid: ["(empty)"] };
  const invalid = requested.filter((r) => !isCheckCategory(r));
  if (invalid.length > 0) return { invalid };
  return { categories: requested as CheckCategory[] };
}

export interface RunCheckOptions {
  cwd?: string;
  /** Preloaded config (the CLI already has one for governance); else loaded from cwd. */
  config?: kitConfig;
  /** Fetch release data for the runtime rows instead of reading the cache only (`--online`). */
  online?: boolean;
  verifyVercelToken?: boolean;
  /** Fail (not warn) on untested files — the CLI's --enforce-tests. */
  enforceTests?: boolean;
  /** Security gate posture (lenient / fail-on-warning) for the verdict. */
  gate?: GateOpts;
  /** Progress hook — the CLI wraps each dimension in a spinner; default runs plain. */
  step?: <T>(label: string, fn: () => Promise<T>) => Promise<T>;
  /**
   * Run only these dimensions. Undefined/empty = all of them.
   *
   * A narrowed run reports a verdict over what it ACTUALLY ran, and sets
   * `scope` on the result so no consumer can read a partial green as a full one.
   * Omitted dimensions are absent, never synthesised as passes.
   */
  categories?: readonly CheckCategory[];
}

/**
 * Narrowing. An empty or absent list means every default dimension, so the default path cannot be
 * narrowed by accident, and an opt-in dimension runs only when it is named. `scope` is what was
 * actually selected (null for a default run), so no consumer can read a partial green as a full one.
 */
function resolveSelection(categories: readonly CheckCategory[] | undefined): {
  wants: (dim: CheckCategory) => boolean;
  scope: CheckCategory[] | null;
} {
  const selected = categories && categories.length > 0 ? categories : null;
  const effective = selected ?? CHECK_CATEGORIES.filter((c) => !OPT_IN_CATEGORIES.includes(c));
  return { wants: (dim) => effective.includes(dim), scope: selected ? [...selected] : null };
}

async function upstreamDimension(
  run: boolean,
  step: <T>(label: string, fn: () => Promise<T>) => Promise<T>,
  cwd: string,
): Promise<UpstreamCheckRow[]> {
  return run ? await step("upstream versions", () => checkUpstream(cwd)) : [];
}

/** The security dimension: the scanners, then one row per runtime the project uses. */
async function securityRows(cwd: string, online: boolean | undefined, config: kitConfig) {
  const rows = await checkSecurityWithProjects(
    cwd,
    config.projects?.paths,
    checkSecurity,
    clientExposureExtras(config),
  );
  const tagged = await tagWithDeployed(rows, config, cwd, online);
  const runtimes = await checkRuntimes(cwd, { online });
  const installs = await checkRuntimeInstalls(cwd, { online });
  const { checkWatchFreshness } = await import("./check-watch-freshness.js");
  const { checkTrackedNodeModules } = await import("./check-tracked-node-modules.js");
  const { checkTrackedBinaries } = await import("./check-tracked-binaries.js");
  const { checkVendorCliPins } = await import("./check-vendor-cli-pin.js");
  const { checkToolCurrencyHere } = await import("./tool-currency-report.js");
  const { checkTerraformLock } = await import("./check-terraform-lock.js");
  const declaredTools = Object.keys(config.tools ?? {});
  return [
    ...tagged,
    ...(await checkTerraformLock(cwd)),
    ...(await checkVendorCliPins(cwd, config.secrets)),
    ...runtimes,
    ...installs,
    ...(await checkGlobalPackages(cwd)),
    ...(await checkTrackedNodeModules(cwd)),
    ...(await checkTrackedBinaries(cwd)),
    ...checkMiseLatest(cwd),
    ...checkWatchFreshness(cwd),
    ...(await checkToolCurrencyHere(declaredTools, resolveAirGap(config.air_gap).enabled)),
  ];
}

async function collectSecrets(config: kitConfig, cwd: string, verifyVercelToken?: boolean) {
  if (!verifyVercelToken) return checkSecrets(config.secrets!, cwd);
  const token = config.secrets?.keys?.VERCEL_TOKEN;
  if (token?.source !== "env") {
    return {
      templateExists: null,
      keys: [
        {
          name: "VERCEL_TOKEN",
          source: "env",
          available: false,
          unverified: true,
          detail: 'Unverified: VERCEL_TOKEN must be declared with source = "env"',
        },
      ],
    };
  }
  return checkSecrets({ keys: { VERCEL_TOKEN: token } }, cwd, {
    verifyVercelToken: true,
    offline: resolveAirGap(config.air_gap).enabled,
  });
}

export async function runCheckGate(opts: RunCheckOptions = {}): Promise<CheckRunResult> {
  const cwd = opts.cwd ?? process.cwd();
  const config = opts.config ?? (await loadConfig(resolve(cwd, KIT_FILE)));
  const step = opts.step ?? (<T>(_label: string, fn: () => Promise<T>): Promise<T> => fn());

  const { wants, scope } = resolveSelection(opts.categories);

  const tools =
    wants("tools") && config.tools
      ? await step("tools", async () => {
          // Currency from the cache only: the gate reports drift it already knows about and
          // never makes the network a dependency of `kit check` (#500, requirement 6).
          const { cachedCurrencyChecker } = await import("./tool-inventory.js");
          const { resolveToolBin } = await import("./utils/resolveTool.js");
          return checkTools(config.tools!, resolveToolBin, await cachedCurrencyChecker(), { cwd });
        })
      : [];
  const services =
    wants("services") && config.services
      ? await step("services", () => checkServices(config.services!, cwd))
      : [];
  const secrets =
    wants("secrets") && config.secrets
      ? await step("secrets", () => collectSecrets(config, cwd, opts.verifyVercelToken))
      : { templateExists: null, keys: [] };
  const skills =
    wants("skills") && config.skills ? await step("skills", () => checkSkills(config.skills!)) : [];
  const hooks =
    wants("hooks") && config.hooks && isGitRepository(".git", cwd)
      ? await step("git hooks", () => checkHooks(config.hooks!, ".git", cwd))
      : [];
  const webSearch =
    wants("web") && config.web?.search
      ? await step("web search", () => checkWebSearch(config.web!.search!))
      : null;
  const deploy = wants("deploy")
    ? await step("deploy config", () => checkDeploy(config.deploy, cwd, { online: opts.online }))
    : [];
  const security = wants("security")
    ? await step("security scan", () => securityRows(cwd, opts.online, config))
    : [];
  const locks = wants("locks") ? await step("lock files", () => checkLockFiles(config, cwd)) : [];
  const upstream = await upstreamDimension(wants("upstream"), step, cwd);

  // Test-coverage is part of the verdict on every surface (omitting it on one
  // was half of the historical CLI-vs-MCP divergence). Baseline-aware; a
  // corrupt/tampered baseline is ignored (nothing suppressed) and surfaced as a
  // finding — fail-closed + visible, never a crash of the gate.
  const { baseline, ignored: baselineIgnored } = await loadBaselineForGate(cwd);
  if (baselineIgnored && wants("security")) {
    security.push({
      category: "secrets",
      name: "baseline integrity",
      status: "warn",
      severity: "low",
      detail: `${BASELINE_FILE} ignored (${baselineIgnored}) — gating on all findings; re-freeze with 'kit baseline freeze'`,
    });
  }
  const tests = wants("tests")
    ? await step("test coverage", () =>
        checkTests({
          // `checkTests` defaulted `cwd` to `process.cwd()` and this call never passed one, so the
          // coverage dimension measured the calling process's tree instead of the governed one.
          cwd,
          enforce: opts.enforceTests,
          requireSmoke: config.tests?.require_smoke === true,
          baseline: baselineGet(baseline, "tests", "untested_files"),
        }),
      )
    : [];

  const verdict = computeCheckVerdict(
    {
      tools,
      services,
      secrets: secrets.keys,
      skills,
      hooks,
      deploy,
      security,
      tests,
      locks,
    },
    opts.gate ?? {},
  );

  return {
    ok: verdict.ok,
    verdict,
    tools,
    services,
    secrets,
    skills,
    hooks,
    webSearch,
    deploy,
    security,
    tests,
    locks,
    upstream,
    scope,
  };
}

/**
 * Flatten a check run into the machine-readable rows `kit check --json` emits
 * and `kit review`'s check stage reports — one mapping, so the row shape can't
 * fork between surfaces.
 */
/** Preserve both findings and incomplete coverage across check and CI output. */
export function securityCheckToJson(row: SecurityCheckResult): JsonCheck {
  const s = checkFindingEvidence(row);
  return {
    name: s.name,
    status: s.status,
    detail: s.detail,
    category: `security/${s.category}`,
    ...(s.severity ? { severity: s.severity } : {}),
    ...(s.didNotRun ? { didNotRun: true } : {}),
    ...(s.hasFindings ? { hasFindings: true } : {}),
    ...(s.scanIncomplete ? { scanIncomplete: true } : {}),
    ...(s.evidenceStatus ? { evidenceStatus: s.evidenceStatus } : {}),
    ...(s.evidenceSources ? { evidenceSources: s.evidenceSources } : {}),
    ...(s.sourceEvidence ? { sourceEvidence: s.sourceEvidence } : {}),
    ...(s.findingSources ? { findingSources: s.findingSources } : {}),
    ...(s.reportedMarks?.length ? { reportedMarks: s.reportedMarks } : {}),
    // The text table prints these three; a JSON consumer (CI annotations, a GRC importer) must
    // get the same citation, affected files and remediation instead of a poorer copy.
    ...(s.rule ? { rule: s.rule } : {}),
    ...(s.files?.length ? { files: s.files } : {}),
    ...(s.suggestion ? { suggestion: s.suggestion } : {}),
  };
}

function secretCheckRow(s: SecretStatus): JsonCheck {
  return {
    name: s.name,
    status: s.unverified ? "warn" : s.available ? "pass" : "fail",
    detail: s.detail ?? (s.available ? "available" : "missing"),
    category: "secrets",
    ...(s.state && { secretState: s.state }),
    ...(s.unverified && { didNotRun: true }),
  };
}

/** "not installed" only when neither mise nor PATH has the tool. */
function toolDetail(t: ToolStatus): string {
  if (t.unmanaged) return t.unmanaged;
  if (t.installed) return `installed ${t.installed}`;
  if (t.path) return `found at ${t.path}, but \`--version\` did not answer`;
  if (t.blockedByTriage) return `blocked by triage: ${t.blockedByTriage}`;
  return "not installed";
}

function hookCheckRow(hook: HookCheckResult): JsonCheck {
  const evidence = hook.findingEvidence;
  const checked = securityCheckToJson({
    category: "exposure",
    name: hook.hookName,
    status: hookCheckStatus(hook),
    detail: hook.detail,
    ...(evidence && {
      hasFindings: true,
      expectedReportedFindingCount: 1,
      findingSources: [{ evidence }],
    }),
    ...(hook.didNotRun && {
      didNotRun: true,
      scanIncomplete: true,
      evidenceStatus: "unavailable",
    }),
  });
  return { ...checked, category: "hooks" };
}

export function checkRunToJsonChecks(r: CheckRunResult): JsonCheck[] {
  return [
    ...r.tools.map((t) => ({
      name: t.name,
      // Found on PATH but not managed by mise: present, and the pin is not enforced — a warning.
      status: (!t.ok ? "fail" : t.unmanaged ? "warn" : "pass") as JsonCheck["status"],
      detail: toolDetail(t),
      category: "tools",
    })),
    ...r.services.map((s) => ({
      name: s.name,
      status: (s.authenticated ? "pass" : s.informational ? "warn" : "fail") as JsonCheck["status"],
      detail: s.informational
        ? s.output || "manual setup (no CLI login)"
        : (s.output ?? (s.authenticated ? "authenticated" : "not authenticated")),
      category: "services",
    })),
    ...r.secrets.keys.map(secretCheckRow),
    ...r.skills.map((s) => ({
      name: s.name,
      status: (s.installed ? "pass" : s.required ? "fail" : "warn") as JsonCheck["status"],
      detail: s.installed ? "installed" : "not installed",
      category: "skills",
    })),
    ...r.hooks.map(hookCheckRow),
    ...(r.webSearch
      ? [
          {
            name: r.webSearch.provider,
            status: (r.webSearch.healthy ? "pass" : "fail") as JsonCheck["status"],
            detail: r.webSearch.error ?? (r.webSearch.healthy ? "healthy" : "unhealthy"),
            category: "web-search",
          },
        ]
      : []),
    ...r.deploy.map((d) => ({
      name: d.provider === "deploy" ? "deploy" : `${d.provider}/${d.environment}/${d.project}`,
      status: d.status as JsonCheck["status"],
      detail: d.detail,
      category: "deploy",
      ...(d.didNotRun ? { didNotRun: true as const } : {}),
    })),
    ...r.locks.map((l) => ({
      name: l.category === "skills-lock" ? "skills-lock.json" : "cli-lock.json",
      status: (l.inSync ? "pass" : l.exists ? "warn" : "fail") as JsonCheck["status"],
      detail: l.detail,
      category: "lock",
    })),
    // `severity` and `didNotRun` are carried through deliberately: JsonCheck has always
    // declared severity and this projection silently dropped it, and didNotRun is what lets
    // a consumer tell "stopped failing" from "stopped looking" (see scan-diff.ts).
    ...r.security.map(securityCheckToJson),
    ...r.tests.map((t) => ({
      name: t.name,
      status: t.status,
      detail: t.detail,
      category: "tests",
    })),
    ...upstreamToJsonChecks(r.upstream),
  ];
}
