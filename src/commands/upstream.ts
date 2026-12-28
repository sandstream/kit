// `kit upstream check` command: what changed upstream for the services this project uses.
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import { stripControl } from "../upstream-sources.js";
import type { UpstreamReport, UpstreamRow } from "../upstream-report.js";
import type { RuntimeRow } from "../upstream-runtime-report.js";
import type { UpdatesReport } from "../upstream-updates.js";

/** An error message with any terminal control character removed, for text a repository can shape. */
export function safeMessage(err: unknown): string {
  return stripControl(err instanceof Error ? err.message : String(err));
}

function mark(verdict: UpstreamRow["verdict"]): string {
  switch (verdict) {
    case "current":
      return `${c.green}✓${c.reset}`;
    case "unknown":
    case "skipped":
      return `${c.dim}?${c.reset}`;
    case "upgrade available":
      return `${c.yellow}!${c.reset}`;
    default:
      return `${c.red}✗${c.reset}`;
  }
}

export function describeRow(row: UpstreamRow): string[] {
  const name = stripControl(row.package ?? row.label);
  const where =
    row.manifest && row.manifest !== "package.json" ? ` (${stripControl(row.manifest)})` : "";
  const versions =
    row.installed || row.latest
      ? `${row.installed ?? "?"} -> ${row.latest ?? "?"}${row.bump !== "unknown" && row.bump !== "none" ? ` (${row.bump})` : ""}`
      : "";
  const lines = [
    `  ${mark(row.verdict)} ${c.bold}${name}${c.reset}${where}  ${versions}  ${c.dim}${row.verdict}${c.reset}`,
  ];
  for (const hit of row.notes)
    lines.push(`      ${c.dim}${stripControl(hit.tag)}: ${stripControl(hit.line)}${c.reset}`);
  if (row.notes.length > 0) {
    lines.push(
      `      ${c.dim}(keyword match on release notes, not proof that code must change)${c.reset}`,
    );
  }
  if (!row.notesAvailable && row.verdict !== "current" && row.verdict !== "skipped") {
    lines.push(`      ${c.dim}no GitHub release notes could be read for this service${c.reset}`);
  }
  if (row.detail) lines.push(`      ${c.dim}${stripControl(row.detail)}${c.reset}`);
  return lines;
}

export function describeRuntime(row: RuntimeRow): string[] {
  const mark =
    row.verdict === "current"
      ? `${c.green}✓${c.reset}`
      : row.verdict === "unknown" || row.verdict === "skipped"
        ? `${c.dim}?${c.reset}`
        : row.verdict === "patch available"
          ? `${c.yellow}!${c.reset}`
          : `${c.red}✗${c.reset}`;
  const versions = `${row.installed ?? "?"} -> ${row.latest ?? "?"}`;
  const declared = row.declared
    ? `  ${c.dim}declared ${stripControl(row.declared)} (${stripControl(row.declaredFrom ?? "")})${c.reset}`
    : "";
  const lines = [
    `  ${mark} ${c.bold}${stripControl(row.label)}${c.reset}  ${versions}  ${c.dim}${row.verdict}${c.reset}${declared}`,
  ];
  for (const line of row.evidence) lines.push(`      ${c.dim}${stripControl(line)}${c.reset}`);
  if (row.detail) lines.push(`      ${c.dim}${stripControl(row.detail)}${c.reset}`);
  return lines;
}

function renderText(report: UpstreamReport): void {
  console.log(
    `${c.bold}kit upstream${c.reset}  ${c.dim}latest versions and release notes of the services in use${c.reset}`,
  );
  if (report.status === "skipped") {
    console.log(
      `  skipped (${report.reason ?? "no network"}): no version was looked up, nothing is reported as current`,
    );
  }
  if (report.rows.length === 0 && report.runtimes.length === 0) {
    console.log("  no cataloged service or runtime found in .kit.toml or the project files");
  }
  for (const row of report.rows) for (const line of describeRow(row)) console.log(line);
  if (report.runtimes.length > 0) {
    console.log(
      `${c.cyan}Runtimes${c.reset}  ${c.dim}installed interpreter against its latest patch${c.reset}`,
    );
    for (const row of report.runtimes) for (const line of describeRuntime(row)) console.log(line);
  }
  for (const s of report.skippedInputs) {
    console.log(`  ${c.yellow}!${c.reset} could not read ${s.path}: ${s.reason}`);
  }
}

/** The packages kit does not look up itself: which bot covers them, and what it has open. */
export function describeUpdates(updates: UpdatesReport): string[] {
  const lines = [
    `${c.cyan}Other packages${c.reset}  ${c.dim}kit does not look these up; this is who does${c.reset}`,
  ];
  for (const e of updates.ecosystems) {
    const only = e.developmentOnly ? ", development packages only" : "";
    const good = e.by !== null && !e.developmentOnly;
    const icon = good ? `${c.green}✓${c.reset}` : `${c.yellow}!${c.reset}`;
    lines.push(
      `  ${icon} ${c.bold}${e.label}${c.reset}  ${e.by ? e.by + only : "nobody: no Dependabot or Renovate config covers it"}`,
    );
  }
  if (updates.open === null) {
    lines.push(
      `  ${c.dim}?${c.reset} open update pull requests: not read (${updates.reason ?? "unknown"})`,
    );
  } else if (updates.open.length === 0) {
    lines.push(`  ${c.green}✓${c.reset} no open update pull request`);
  }
  for (const pr of updates.open ?? []) {
    lines.push(
      `  ${c.yellow}!${c.reset} #${pr.number} ${stripControl(pr.title)}  ${c.dim}${pr.by}, open since ${stripControl(pr.createdAt).slice(0, 10)}${c.reset}`,
    );
  }
  return lines;
}

export async function cmdUpstream(): Promise<boolean> {
  const args = process.argv.slice(3).filter((a) => !a.startsWith("--"));
  if (args.length > 1 || (args.length === 1 && args[0] !== "check")) {
    console.error(`${c.red}usage: kit upstream [check] [--json] [--enforce]${c.reset}`);
    return false;
  }
  const { buildUpstreamReport, enforceFails } = await import("../upstream-report.js");
  const { buildUpdatesReport } = await import("../upstream-updates.js");
  let report: UpstreamReport;
  let updates: UpdatesReport;
  try {
    [report, updates] = await Promise.all([
      buildUpstreamReport(process.cwd()),
      buildUpdatesReport(process.cwd()),
    ]);
  } catch (err) {
    console.error(`${c.red}kit upstream: ${safeMessage(err)}${c.reset}`);
    return false;
  }
  const failed = hasFlag(process.argv, "--enforce") && enforceFails(report);
  if (hasFlag(process.argv, "--json"))
    console.log(JSON.stringify({ ok: !failed, ...report, updates }, null, 2));
  else {
    renderText(report);
    if (updates.ecosystems.length > 0) console.log(describeUpdates(updates).join("\n"));
  }
  return !failed;
}
