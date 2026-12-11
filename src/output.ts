import type { AuditEvent } from "./audit.js";
import type { ToolStatus } from "./check-tools.js";
import type { ServiceStatus } from "./check-services.js";
import type { SecretStatus } from "./check-secrets.js";
import type { SkillCheckResult } from "./check-skills.js";
import { SECURITY_CATEGORIES, type SecurityCheckResult } from "./security-types.js";
import type { LockCheckResult } from "./check-lock.js";
import type { WebSearchStatus } from "./check-web-search.js";
import type { DeployCheckResult } from "./check-deploy.js";
import { safeStatusLine } from "./utils/redactSecrets.js";
import { c } from "./utils/colors.js";
import { formatHitlSections, type HitlBlock } from "./hitl.js";
import type { JsonCheck } from "./cli-checks-shared.js";

const CHECK = `${c.green}✓${c.reset}`;
const CROSS = `${c.red}✗${c.reset}`;
const WARN = `${c.yellow}!${c.reset}`;

function pad(s: string, len: number): string {
  // Strip ANSI for length calculation
  const stripped = s.replace(/\x1b\[[0-9;]*m/g, "");
  return s + " ".repeat(Math.max(0, len - stripped.length));
}

function header(title: string): void {
  console.log();
  console.log(`${c.bold}${c.cyan}${title}${c.reset}`);
  console.log(`${c.dim}${"─".repeat(50)}${c.reset}`);
}

/** Section header for a group of live steps (e.g. "Checks"). */
export function stepHeader(title: string): void {
  header(title);
}

/** Human-readable duration: sub-second in ms, otherwise one-decimal seconds. */
export function fmtDuration(ms: number): string {
  return ms < 1000 ? `${Math.round(ms)}ms` : `${(ms / 1000).toFixed(1)}s`;
}

/**
 * Run a labeled async step with live terminal feedback + timing.
 *
 * On a TTY: prints a "running" line, then rewrites it in place to ✓/✗ with the
 * elapsed time. On a pipe/CI (non-TTY): prints a start line and a separate end
 * line (no cursor rewrite, so logs stay readable). Returns the fn's result; on
 * throw, marks the step ✗ and re-throws so callers keep their control flow.
 *
 * Shares its visual language (▶ / ✓ / ✗ + step duration) with the shell
 * pre-commit hook generated in hooks.ts.
 */
export async function runStep<T>(label: string, fn: () => Promise<T> | T): Promise<T> {
  const start = Date.now();
  const tty = process.stdout.isTTY === true;

  if (tty) {
    process.stdout.write(`  ${c.cyan}▶${c.reset} ${label}${c.dim}…${c.reset}`);
  } else {
    console.log(`  ${c.cyan}▶${c.reset} ${label}`);
  }

  try {
    const result = await fn();
    const dur = `${c.dim}${fmtDuration(Date.now() - start)}${c.reset}`;
    if (tty) {
      process.stdout.write(`\r\x1b[K  ${CHECK} ${label}  ${dur}\n`);
    } else {
      console.log(`  ${CHECK} ${label}  ${dur}`);
    }
    return result;
  } catch (err) {
    const dur = `${c.dim}${fmtDuration(Date.now() - start)}${c.reset}`;
    if (tty) {
      process.stdout.write(`\r\x1b[K  ${CROSS} ${label}  ${dur}\n`);
    } else {
      console.log(`  ${CROSS} ${label}  ${dur}`);
    }
    throw err;
  }
}

/** ✗ when the pin fails; ! when it passes but is unenforced (not mise's) or behind. */
function toolIcon(tool: ToolStatus): string {
  if (!tool.ok) return CROSS;
  const drift = tool.currency?.drift;
  if (tool.unmanaged || drift === "behind") return `${c.yellow}!${c.reset}`;
  return drift === "unknown" ? `${c.dim}−${c.reset}` : CHECK;
}

function currencyNote(drift: ToolStatus["currency"]): string {
  if (drift?.drift === "behind") {
    return `  ${c.yellow}${drift.installed} → ${drift.latest} available${c.reset}`;
  }
  if (drift?.drift === "ahead") return `  ${c.dim}ahead of ${drift.latest}${c.reset}`;
  if (drift?.drift === "unknown") return `  ${c.dim}currency unchecked: ${drift.reason}${c.reset}`;
  return "";
}

/** The version cell: "not installed" only when neither mise nor PATH found the tool. */
function toolVersionCell(tool: ToolStatus): string {
  if (tool.installed) return `${c.dim}${tool.installed}${c.reset}`;
  if (tool.path) {
    return `${c.red}version unreadable${c.reset}  ${c.dim}found at ${tool.path}${c.reset}`;
  }
  return tool.blockedByTriage
    ? `${c.red}blocked by triage${c.reset}  ${c.dim}${tool.blockedByTriage}${c.reset}`
    : `${c.red}not installed${c.reset}`;
}

export function printToolsTable(tools: ToolStatus[]): void {
  if (tools.length === 0) return;

  header("Tools");

  const nameWidth = Math.max(12, ...tools.map((t) => t.name.length)) + 2;

  for (const tool of tools) {
    // Currency is its own axis: a tool can satisfy its pin and still be six majors old, which
    // is exactly what `✓ vercel 53.1.1 (need latest)` hid (#500). `behind` shows as a warning
    // icon; `unknown` says why it could not be checked rather than borrowing the pass icon.
    const icon = toolIcon(tool);
    const name = pad(tool.name, nameWidth);
    const version = toolVersionCell(tool);
    const required = `${c.gray}(need ${tool.required})${c.reset}`;
    const note = currencyNote(tool.currency);
    const from = tool.source ? `  ${c.gray}[${tool.source}]${c.reset}` : "";
    const managed = tool.unmanaged ? `  ${c.yellow}${tool.unmanaged}${c.reset}` : "";
    console.log(`  ${icon} ${name} ${version}  ${required}${from}${managed}${note}`);
  }
}

export function printServicesTable(services: ServiceStatus[]): void {
  if (services.length === 0) return;

  header("Services");

  const nameWidth = Math.max(12, ...services.map((s) => s.name.length)) + 2;

  for (const svc of services) {
    const icon = svc.authenticated ? CHECK : CROSS;
    const name = pad(svc.name, nameWidth);
    const status = svc.authenticated
      ? `${c.green}authenticated${c.reset}`
      : `${c.red}not authenticated${c.reset}`;
    const detail = svc.output ? `  ${c.gray}${safeStatusLine(svc.output, 60)}${c.reset}` : "";
    console.log(`  ${icon} ${name} ${status}${detail}`);
  }
}

export function printSecretsTable(templateExists: boolean | null, secrets: SecretStatus[]): void {
  if (secrets.length === 0 && templateExists === null) return;

  header("Secrets");

  if (templateExists !== null) {
    const icon = templateExists ? CHECK : CROSS;
    const status = templateExists ? `${c.green}found${c.reset}` : `${c.red}missing${c.reset}`;
    console.log(`  ${icon} ${pad("template", 14)} ${status}`);
  }

  // When every 1Password-backed secret fails with the same auth error,
  // collapse them into one banner line instead of spamming N identical rows.
  const opSecrets = secrets.filter((s) => s.source === "1password");
  const opUnauth = opSecrets.filter((s) => s.detail.startsWith("1Password not authenticated"));
  const aggregate1pUnauth = opSecrets.length > 0 && opUnauth.length === opSecrets.length;

  if (aggregate1pUnauth) {
    console.log(
      `  ${CROSS} ${c.red}1Password not authenticated${c.reset} ${c.gray}(${opUnauth.length} secret(s) blocked)${c.reset}`,
    );
    console.log(`    ${c.yellow}→ run 'op signin' to authenticate${c.reset}`);
  }

  const renderable = aggregate1pUnauth ? secrets.filter((s) => s.source !== "1password") : secrets;

  if (renderable.length === 0) return;

  const nameWidth = Math.max(14, ...renderable.map((s) => s.name.length)) + 2;

  for (const secret of renderable) {
    const icon = secret.available ? CHECK : CROSS;
    const name = pad(secret.name, nameWidth);
    const source = `${c.gray}[${secret.source}]${c.reset}`;
    const detail = secret.available
      ? `${c.green}available${c.reset}`
      : `${c.red}${secret.detail}${c.reset}`;
    console.log(`  ${icon} ${name} ${source} ${detail}`);
  }
}

export function printSkillsTable(skills: SkillCheckResult[]): void {
  if (skills.length === 0) return;

  header("Skills");

  const nameWidth = Math.max(12, ...skills.map((s) => s.name.length)) + 2;

  for (const skill of skills) {
    const icon = skill.installed ? CHECK : skill.required ? CROSS : WARN;
    const name = pad(skill.name, nameWidth);
    const tag = skill.required ? `${c.gray}[required]${c.reset}` : `${c.gray}[optional]${c.reset}`;
    const status = skill.installed
      ? `${c.green}installed${c.reset}`
      : skill.required
        ? `${c.red}missing${c.reset}`
        : `${c.yellow}not installed${c.reset}`;
    const version = `${c.dim}${skill.versionSpec}${c.reset}`;
    console.log(`  ${icon} ${name} ${tag} ${status}  ${version}`);
  }
}

export function printWebSearchStatus(status: WebSearchStatus | null): void {
  if (!status) return;

  header("Web Search");

  const icon = status.healthy ? CHECK : CROSS;
  const name = pad(status.provider, 14);
  const configured = status.configured
    ? `${c.green}configured${c.reset}`
    : `${c.yellow}not configured${c.reset}`;
  const health = status.healthy ? `${c.green}healthy${c.reset}` : `${c.red}unhealthy${c.reset}`;
  const detail = status.error
    ? `${c.gray}${status.error}${c.reset}`
    : status.url
      ? `${c.gray}${status.url}${c.reset}`
      : "";

  console.log(`  ${icon} ${name} ${configured}  ${health}`);
  if (detail) {
    console.log(`    ${detail}`);
  }
}

export function printDeployTable(results: DeployCheckResult[]): void {
  if (results.length === 0) return;

  header("Deploy");

  const targetWidth = Math.max(
    18,
    ...results.map((r) =>
      r.provider === "deploy" ? "deploy".length : `${r.provider}/${r.environment}`.length,
    ),
  );
  const projectWidth = Math.max(10, ...results.map((r) => r.project.length)) + 2;

  for (const result of results) {
    const icon =
      result.status === "pass"
        ? CHECK
        : result.status === "fail"
          ? CROSS
          : result.status === "warn"
            ? WARN
            : `${c.dim}−${c.reset}`;
    const target =
      result.provider === "deploy" ? "deploy" : `${result.provider}/${result.environment}`;
    const statusColor =
      result.status === "pass"
        ? c.green
        : result.status === "fail"
          ? c.red
          : result.status === "warn"
            ? c.yellow
            : c.dim;
    const remote = result.remoteEnv ? ` ${c.dim}[${result.remoteEnv}]${c.reset}` : "";
    console.log(
      `  ${icon} ${pad(target, targetWidth)} ${pad(result.project, projectWidth)} ${statusColor}${result.status}${c.reset}${remote}  ${c.gray}${result.detail}${c.reset}`,
    );
  }
}

export function printSecurityTable(results: SecurityCheckResult[]): void {
  if (results.length === 0) return;

  header("Security");

  // Group by category
  const byCategory: Record<string, SecurityCheckResult[]> = {};
  for (const result of results) {
    if (!byCategory[result.category]) {
      byCategory[result.category] = [];
    }
    byCategory[result.category].push(result);
  }

  // The single list the result type is derived from, so a new category cannot exist in the type
  // and be missing here — a row that gates the build and never prints is the false green in
  // miniature.
  const categories = SECURITY_CATEGORIES;

  for (const category of categories) {
    const items = byCategory[category];
    if (!items || items.length === 0) continue;

    const nameWidth = Math.max(20, ...items.map((r) => r.name.length)) + 2;

    for (const result of items) {
      const icon =
        result.status === "pass"
          ? CHECK
          : result.status === "fail"
            ? CROSS
            : result.status === "warn"
              ? WARN
              : `${c.dim}−${c.reset}`;

      const name = pad(result.name, nameWidth);

      const statusColor =
        result.status === "pass"
          ? c.green
          : result.status === "fail"
            ? c.red
            : result.status === "warn"
              ? c.yellow
              : c.dim;

      const detail = `${c.gray}${result.detail}${c.reset}`;

      const severity = result.severity ? `${c.dim}[${result.severity}]${c.reset}` : "";

      const ruleTag = result.rule ? ` ${c.dim}[${result.rule.id}]${c.reset}` : "";

      console.log(
        `  ${icon} ${name} ${statusColor}${result.status}${c.reset}  ${detail} ${severity}${ruleTag}`,
      );

      // Show affected files if available (limit to first 5)
      if (result.files && result.files.length > 0) {
        const filesToShow = result.files.slice(0, 5);
        for (const file of filesToShow) {
          console.log(`    ${c.dim}• ${file}${c.reset}`);
        }
        if (result.files.length > 5) {
          console.log(`    ${c.dim}... and ${result.files.length - 5} more file(s)${c.reset}`);
        }
      }

      // Show suggestion/remediation if available
      if (result.suggestion) {
        console.log(`    ${c.yellow}${result.suggestion}${c.reset}`);
      }
    }
  }
}

export function printLockTable(results: LockCheckResult[]): void {
  if (results.length === 0) return;

  header("Lock Files");

  for (const result of results) {
    const icon = result.inSync ? CHECK : result.exists ? WARN : CROSS;
    const name = result.category === "skills-lock" ? "skills-lock.json" : "cli-lock.json";
    const status = result.inSync
      ? `${c.green}in sync${c.reset}`
      : result.exists
        ? `${c.yellow}out of sync${c.reset}`
        : `${c.red}missing${c.reset}`;
    const detail = `${c.gray}${result.detail}${c.reset}`;
    console.log(`  ${icon} ${pad(name, 20)} ${status}  ${detail}`);

    if (result.missing.length > 0 && result.missing.length <= 5) {
      const missingList = result.missing.join(", ");
      console.log(`    ${c.dim}Missing: ${missingList}${c.reset}`);
    }
  }
}

export function printAuditTable(events: AuditEvent[]): void {
  if (events.length === 0) {
    console.log(`${c.dim}No audit log entries found.${c.reset}`);
    return;
  }

  header("Audit Log");

  const opWidth = Math.max(14, ...events.map((e) => e.operation.length)) + 2;
  const envWidth = Math.max(6, ...events.map((e) => e.environment.length)) + 2;
  const actorWidth =
    Math.max(8, ...events.map((e) => (e.agent_name ?? e.agent_id ?? "unknown").length)) + 2;
  const repoWidth = Math.max(4, ...events.map((e) => (e.repo ?? "—").length)) + 2;

  for (const event of events) {
    const icon = event.success ? CHECK : CROSS;
    const ts = new Date(event.timestamp).toLocaleString();
    const op = pad(event.operation, opWidth);
    const env = pad(`[${event.environment}]`, envWidth + 2);
    const actor = pad(event.agent_name ?? event.agent_id ?? "unknown", actorWidth);
    const duration = event.duration_ms != null ? `${c.dim}${event.duration_ms}ms${c.reset}` : "";
    // Where it happened, and whether it was a test. Both were missing for every one of the 7 199
    // entries in kit's own log, which is why nobody could tell operator activity from the suite's.
    // Entries written before those fields existed print an em dash rather than a guess.
    const repo = pad(event.repo ?? "—", repoWidth);
    const marker = event.test ? `${c.dim}test${c.reset}` : "    ";

    console.log(
      `  ${icon} ${c.dim}${ts}${c.reset}  ${op}  ${c.gray}${env}${c.reset}  ${actor}  ${c.dim}${repo}${c.reset}  ${marker}  ${duration}`,
    );

    if (event.error) {
      console.log(`    ${c.red}Error: ${event.error}${c.reset}`);
    }
  }
}

interface SummaryCounts {
  total: number;
  ok: number;
  skipped: number;
  setupGaps: number;
  incompleteScans: number;
  realIssues: number;
}

const notPassOrSkip = (r: { status: string }): boolean =>
  r.status !== "pass" && r.status !== "skip";

/**
 * Rows whose failure is the machine's setup, not a finding: a tool not installed, a service not
 * logged in, a secret not set, a skill, a hook or a lock file not in place, a search provider down.
 */
const SETUP_CATEGORIES = new Set([
  "tools",
  "services",
  "secrets",
  "skills",
  "hooks",
  "lock",
  "web-search",
]);

/**
 * The verdict line's counts, over the same rows `kit check --json` reports (`checkRunToJsonChecks`),
 * so `n/total passed` and `could not run` are the JSON summary's `passed`, `passed + failed +
 * warnings + skipped` and `skipped`, and every failing or warning row lands in a bucket below.
 * It used to count tools, services, secrets, security and deploy only: on kit's own repo it read
 * 33/82 where `--json` read 34/86, and a failing hook row was counted nowhere, so a run whose only
 * failure was a hook printed "no checks applied here" (kit-research#297, A4).
 */
function countSummary(rows: readonly JsonCheck[]): SummaryCounts {
  // A skip is NOT a pass. Counting them together produced "All 25 checks passed ✓" on a tree where
  // 15 checks never ran and the code one directory down had 30 known vulnerabilities, the same
  // defect class as #517 (a skipped CI check rendering as success), one level up in the verdict
  // line itself. Skips still do not GATE: they are counted and named, not failed.
  const problems = rows.filter(notPassOrSkip);
  // P5: separate SETUP GAPS (a tool not installed, a service not logged in, a scanner that
  // couldn't run) from REAL issues (an actual finding a check produced). On a fresh clone the
  // gap is almost all setup, so a flat "8 issues" reads as failure when it isn't. A security
  // result can contain a real finding even when its scan is incomplete. Count both facts for it.
  const checked = problems.filter((r) => !SETUP_CATEGORIES.has(r.category));
  return {
    total: rows.length,
    ok: rows.filter((r) => r.status === "pass").length,
    skipped: rows.filter((r) => r.status === "skip").length,
    setupGaps:
      problems.length -
      checked.length +
      checked.filter((r) => r.didNotRun && !r.scanIncomplete).length,
    incompleteScans: checked.filter((r) => r.scanIncomplete).length,
    realIssues: checked.filter((r) => !r.didNotRun || r.hasFindings).length,
  };
}

const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? "" : "s"}`;

function printProblems(n: SummaryCounts): void {
  const parts = [`${c.bold}${n.ok}/${n.total} passed${c.reset}`];
  if (n.skipped > 0) parts.push(`${c.dim}${n.skipped} could not run${c.reset}`);
  if (n.setupGaps > 0) parts.push(`${c.yellow}${plural(n.setupGaps, "setup gap")}${c.reset}`);
  if (n.incompleteScans > 0) {
    parts.push(`${c.yellow}${plural(n.incompleteScans, "incomplete check")}${c.reset}`);
  }
  if (n.realIssues > 0) parts.push(`${c.red}${plural(n.realIssues, "real issue")}${c.reset}`);
  console.log(parts.join(`${c.dim}  ·  ${c.reset}`));
  console.log();
  if (n.setupGaps > 0) {
    console.log(
      `${c.dim}Setup gaps are expected on a fresh clone — run ${c.reset}${c.bold}kit install${c.reset}${c.dim} / ${c.reset}${c.bold}kit login${c.reset}${c.dim} / ${c.reset}${c.bold}kit secrets${c.reset}${c.dim}.${c.reset}`,
    );
  }
  if (n.realIssues > 0) {
    console.log(
      `${c.dim}Real issues are genuine findings — run ${c.reset}${c.bold}kit check --category security${c.reset}${c.dim} for detail.${c.reset}`,
    );
  }
}

function printVerdict(n: SummaryCounts, rowsAbove: boolean): void {
  // Three states, not two: everything ran and passed; everything that ran passed but some could
  // not run; something is actually wrong. Collapsing the middle state into the first is what made
  // a directory with 15 non-runs read as "All 25 checks passed".
  const allGood = n.total - n.ok - n.skipped === 0;
  if (n.total === 0) {
    // "All 0 checks passed" is the emptiest possible false green.
    console.log(`${c.dim}no checks applied here${c.reset}`);
  } else if (allGood && n.skipped === 0) {
    console.log(`${c.bold}${c.green}All ${n.total} checks passed ✓${c.reset}`);
  } else if (allGood) {
    // Everything that ran passed, but not everything ran, and the count says which is which.
    console.log(
      `${c.bold}${c.green}${n.ok} passed${c.reset}${c.dim}  ·  ${c.reset}${c.dim}${n.skipped} could not run${c.reset}`,
    );
    // The quiet default prints the summary before any row and a count line for the skips, which
    // says where to find them; "each row above" would point at rows it no longer prints.
    if (!rowsAbove) return;
    console.log();
    console.log(
      `${c.dim}${n.skipped} of ${n.total} check(s) did not run — this verdict covers the other ${n.ok}. Each row above carries its reason.${c.reset}`,
    );
  } else {
    printProblems(n);
  }
}

/**
 * The verdict line over every row `kit check --json` reports (`checkRunToJsonChecks`).
 * `rowsAbove` is false when the summary comes first (the default `kit check` report).
 */
export function printSummary(rows: readonly JsonCheck[], opts: { rowsAbove?: boolean } = {}): void {
  console.log();
  printVerdict(countSummary(rows), opts.rowsAbove !== false);
  console.log();
}

/** The human-action blocks, merged where they share a cause and split into decisions and setup. */
export function printHitlBlocks(blocks: HitlBlock[]): void {
  if (blocks.length === 0) return;
  console.log(formatHitlSections(blocks));
  console.log();
}
