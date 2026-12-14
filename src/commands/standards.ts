/**
 * `kit standards` + `kit baseline` commands — extracted from cli.ts (5.0-alpha
 * god-module split). freezeStandardsBaseline is shared by `standards freeze` and
 * `baseline freeze` (both here), so it stays module-private. Imports only
 * sibling core modules.
 */
import { c } from "../utils/colors.js";
import { hasFlag, flagValue } from "../utils/flags.js";
import { loadConfig } from "../config.js";
import { resolveConfigPath } from "../cli-shared.js";
import type { Baseline } from "../baseline.js";

/**
 * General metrics use TypeScript, Lizard, jscpd, scc and a suppression-comment count.
 * Results warn by default. Enforcement rejects new findings and incomplete analysis.
 */
/**
 * Snapshot every `kit standards` dimension (general + specific + plugins + platform)
 * into the given baseline object and return the total number of findings frozen.
 * Shared by `kit baseline freeze` and `kit standards freeze` so the two never drift.
 */
async function freezeStandardsBaseline(baseline: Baseline, cwd: string): Promise<number> {
  const { collectStandardsKeys } = await import("../check-standards.js");
  const { SPECIFIC_LANGUAGES } = await import("../check-standards-specific.js");
  const { collectSpecificFreeze } = await import("../standards-specific-freeze.js");
  const { collectPluginKeys, DEFAULT_PLUGIN_DIR } = await import("../standards-plugins.js");
  const { collectMjsPluginKeys } = await import("../standards-plugins-exec.js");
  const { collectPlatformKeys } = await import("../check-standards-platform.js");
  const { detectStack } = await import("../stack-detector.js");
  const { baselineGet, baselineSet } = await import("../baseline.js");
  const cfg = await loadConfig(resolveConfigPath()).catch(
    () => ({}) as Awaited<ReturnType<typeof loadConfig>>,
  );

  const general = await collectStandardsKeys(cwd);
  baselineSet(baseline, "standards", "complexity", general.complexity);
  baselineSet(baseline, "standards", "complexity_metrics", general.complexityMetrics);
  baselineSet(baseline, "standards", "duplication", general.duplication);
  baselineSet(baseline, "standards", "size", general.size);
  baselineSet(baseline, "standards", "size_metrics", general.sizeMetrics);
  baselineSet(baseline, "standards", "suppression_metrics", general.suppressionMetrics);
  baselineSet(baseline, "standards", "nesting_metrics", general.nestingMetrics);
  baselineSet(baseline, "standards", "cognitive_metrics", general.cognitiveMetrics);

  const lang = (await detectStack(cwd)).language;
  let specificCount = 0;
  if (SPECIFIC_LANGUAGES.includes(lang)) {
    // A linter that did not run keeps its frozen keys: absent evidence is not a fixed finding.
    const previous = baselineGet(baseline, "standards", `specific/${lang}`);
    const { keys, notRun } = await collectSpecificFreeze(cwd, lang, previous);
    baselineSet(baseline, "standards", `specific/${lang}`, keys);
    specificCount = keys.length;
    for (const l of notRun) {
      console.log(
        `${c.yellow}!${c.reset} ${lang}: ${l.label} did not run; kept its ${l.kept} frozen entr(ies) unchanged.`,
      );
    }
  }

  const dirs =
    cfg.standards?.plugins?.dirs && cfg.standards.plugins.dirs.length > 0
      ? cfg.standards.plugins.dirs
      : [DEFAULT_PLUGIN_DIR];
  const pluginKeys = [
    ...collectPluginKeys(cwd, lang, dirs),
    ...(await collectMjsPluginKeys(cwd, lang, dirs)),
  ];
  baselineSet(baseline, "standards", "plugins", pluginKeys);

  const platformKeys = await collectPlatformKeys(cwd);
  baselineSet(baseline, "standards", "platform", platformKeys);

  return (
    general.complexity.length +
    general.duplication.length +
    general.size.length +
    general.suppressionMetrics.length +
    general.nestingMetrics.length +
    general.cognitiveMetrics.length +
    specificCount +
    pluginKeys.length +
    platformKeys.length
  );
}

/** Print the frozen entries a freeze dropped because they match no current finding. */
async function printDropped(before: Baseline, after: Baseline): Promise<void> {
  const { droppedEntries } = await import("../baseline.js");
  const dropped = droppedEntries(before, after);
  if (dropped.length === 0) return;
  console.log(`  Dropped ${dropped.length} frozen entr(ies) that match no current finding:`);
  for (const d of dropped) console.log(`    - ${d.category}.${d.key}: ${d.entry}`);
}

/** `kit standards freeze` — snapshot ONLY the standards dimensions into the baseline. */
async function cmdStandardsFreeze(): Promise<boolean> {
  const { loadBaseline, saveBaseline, BASELINE_FILE } = await import("../baseline.js");
  const baseline = await loadBaseline();
  const before = structuredClone(baseline);
  const total = await freezeStandardsBaseline(baseline, process.cwd());
  await saveBaseline(baseline);
  console.log(
    `${c.green}✓${c.reset} Wrote ${BASELINE_FILE} — ${total} standards finding(s) frozen (general + specific + plugins + platform).`,
  );
  await printDropped(before, baseline);
  console.log(`  Future \`kit standards\` runs gate only on NEW findings.`);
  return true;
}

/** `kit standards ledger`: each raise and lowering of a frozen value, from git history. */
async function cmdStandardsLedger(): Promise<boolean> {
  const { readLedger, byKey } = await import("../standards-ledger.js");
  let ledger;
  try {
    ledger = await readLedger(process.cwd());
  } catch (err) {
    console.error(`${c.red}✗${c.reset} ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
  if (hasFlag(process.argv, "--json")) {
    console.log(JSON.stringify(ledger, null, 2));
    return true;
  }
  console.log(
    `${c.bold}Baseline ledger${c.reset} ${c.dim}(${ledger.file}, from git log)${c.reset}`,
  );
  console.log(
    `  ${ledger.raises} raise(s), ${ledger.lowerings} lowering(s) over ${ledger.commits} commit(s); ` +
      `${ledger.added} value(s) added, ${ledger.removed} removed`,
  );
  for (const [key, changes] of byKey(ledger.changes)) {
    console.log(`  ${key}`);
    for (const ch of changes) {
      const arrow = ch.direction === "raise" ? `${c.yellow}↑${c.reset}` : `${c.green}↓${c.reset}`;
      const pr = ch.pr === undefined ? "" : ` #${ch.pr}`;
      console.log(
        `    ${arrow} ${ch.from} → ${ch.to}  ${ch.sha.slice(0, 8)} ${ch.date}${pr}  ${c.dim}${ch.subject}${c.reset}`,
      );
    }
  }
  return true;
}

/** Print the score over gates that ran. Findings and incomplete gates are counted separately. */
function printScore(
  summary: { failed: number; findings: number; score: string },
  incomplete: number,
): void {
  const scoreColor =
    summary.failed > 0 ? c.red : summary.findings > 0 || incomplete > 0 ? c.yellow : c.green;
  console.log(
    `  ${scoreColor}score ${summary.score}${c.reset} gates passed` +
      `${summary.findings > 0 ? ` · ${summary.findings} with findings` : ""}` +
      `${incomplete > 0 ? ` · ${c.dim}${incomplete} incomplete gate(s)${c.reset}` : ""}`,
  );
}

/** One line per standards gate, with the files it names. */
function printStandardsRows(
  results: Array<{ status: string; name: string; detail: string; files?: string[] }>,
): void {
  for (const r of results) {
    const icon =
      r.status === "pass"
        ? `${c.green}✓${c.reset}`
        : r.status === "fail"
          ? `${c.red}✗${c.reset}`
          : r.status === "warn"
            ? `${c.yellow}!${c.reset}`
            : `${c.dim}-${c.reset}`;
    console.log(`  ${icon} ${r.name}  ${c.dim}${r.detail}${c.reset}`);
    if (r.files) for (const f of r.files) console.log(`      ${c.dim}- ${f}${c.reset}`);
  }
}

export async function cmdStandards(): Promise<boolean> {
  const sub = process.argv[3];
  if (sub === "freeze") return cmdStandardsFreeze();
  if (sub === "ledger") return cmdStandardsLedger();
  const enforce = hasFlag(process.argv, "--enforce");
  const jsonMode = hasFlag(process.argv, "--json");
  const category = flagValue(process.argv, "--category"); // general | specific | plugins | platform | <lang>
  const { BASELINE_FILE } = await import("../baseline.js");
  const { runStandardsGate } = await import("../standards-run.js");
  // The standards stage in MCP kit_review uses this orchestration too.
  const {
    ok,
    checks: results,
    summary,
    baselineIgnored,
  } = await runStandardsGate({
    enforce,
    category,
  });
  if (baselineIgnored) {
    console.error(
      `${c.yellow}!${c.reset} ${BASELINE_FILE} ignored (${baselineIgnored}) — gating on all findings`,
    );
  }
  const gaps = results.filter((r) => r.didNotRun);
  if (jsonMode) {
    console.log(JSON.stringify({ ok, checks: results, summary }, null, 2));
    return ok;
  }
  console.log(
    `${c.bold}Standards${c.reset} ${c.dim}(general + per-language + plugins + platform — deterministic, zero-LLM)${c.reset}`,
  );
  printStandardsRows(results);
  printScore(summary, gaps.length);
  if (gaps.length > 0 && !enforce) {
    console.log(
      `  ${c.dim}Evidence is incomplete. Check tool availability, report validity and source access. Use --enforce to reject incomplete gates.${c.reset}`,
    );
  }
  return ok;
}
/**
 * `kit baseline freeze` — snapshot current warnings into .kit-baseline.json
 * so future runs only gate on net-new findings. Currently freezes:
 *   - tests.untested_files
 */
export async function cmdBaseline(): Promise<boolean> {
  const first = process.argv[3];
  const sub = first?.startsWith("-") ? undefined : first;
  if (!sub || sub === "--help" || sub === "-h") {
    console.log(`${c.bold}kit baseline${c.reset} — freeze current warnings`);
    console.log("\nUsage:");
    console.log("  kit baseline freeze   Snapshot current findings as the new baseline");
    console.log("  kit baseline show     Print contents of .kit-baseline.json");
    return true;
  }

  const { loadBaseline, saveBaseline, baselineSet, BASELINE_FILE } = await import("../baseline.js");
  const baseline = await loadBaseline();

  if (sub === "show") {
    console.log(JSON.stringify(baseline, null, 2));
    return true;
  }

  if (sub !== "freeze") {
    console.error(`${c.red}Unknown subcommand: ${sub}${c.reset}`);
    return false;
  }

  const before = structuredClone(baseline);
  const { findUntestedSources } = await import("../check-tests.js");
  const { collectDesignKeys } = await import("../check-design.js");
  const untested = await findUntestedSources();
  baselineSet(baseline, "tests", "untested_files", untested);
  const design = await collectDesignKeys();
  baselineSet(baseline, "design", "a11y", design.a11y);
  baselineSet(baseline, "design", "tokens", design.tokens);
  // All standards dimensions (general + specific + plugins + platform) via the shared helper.
  const standardsTotal = await freezeStandardsBaseline(baseline, process.cwd());
  // ADR violations/gaps, via the ADR command's shared freezer (kept in one place so it never drifts).
  const { freezeAdrBaseline } = await import("./adr.js");
  const adrTotal = freezeAdrBaseline(baseline, process.cwd());
  await saveBaseline(baseline);
  console.log(
    `${c.green}✓${c.reset} Wrote ${BASELINE_FILE} — ${untested.length} untested file(s), ${design.a11y.length} a11y, ${design.tokens.length} design-token, ${standardsTotal} standards finding(s), ${adrTotal} ADR finding(s) frozen.`,
  );
  await printDropped(before, baseline);
  console.log(`  Future runs will gate only on NEW findings.`);
  return true;
}
