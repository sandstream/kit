// `kit gha-audit` command — extracted from cli.ts (incremental split).
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";

const FAILED_RUNS = 100;

/** `--never-failed`: a list for a person, so only a missing answer gives a failing exit code. */
async function neverFailed(jsonMode: boolean): Promise<boolean> {
  const { originReader } = await import("../branch-protection-audit.js");
  const { neverFailedChecks, neverFailedLines } = await import("../ci-never-failed.js");
  let error: string;
  try {
    const origin = await originReader(process.cwd());
    if (typeof origin !== "string") {
      const found = await neverFailedChecks(origin.base, origin.read, FAILED_RUNS);
      console.log(jsonMode ? JSON.stringify(found, null, 2) : neverFailedLines(found).join("\n"));
      return true;
    }
    error = origin;
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }
  if (jsonMode) console.log(JSON.stringify({ error }, null, 2));
  else console.error(`kit gha-audit --never-failed: could not read the runs: ${error}`);
  return false;
}

export async function cmdGhaAudit(): Promise<boolean> {
  const jsonMode = hasFlag(process.argv, "--json");
  if (hasFlag(process.argv, "--never-failed")) return neverFailed(jsonMode);
  const { runPipelineAudit } = await import("../ci-audit.js");
  const { runBranchProtectionAudit } = await import("../branch-protection-audit.js");
  const { runActionAdvisories } = await import("../gha-action-advisories.js");
  const results = [
    ...runPipelineAudit(process.cwd()),
    ...(await runActionAdvisories(process.cwd())),
    ...(await runBranchProtectionAudit(process.cwd())),
  ];
  const fails = results.filter((r) => r.status === "fail").length;

  if (jsonMode) {
    console.log(JSON.stringify({ ok: fails === 0, results }, null, 2));
    return fails === 0;
  }

  console.log(
    `${c.bold}kit gha-audit${c.reset}  ${c.dim}CI gates, action advisories, image tags and default branch protection${c.reset}`,
  );
  for (const r of results) {
    const mark =
      r.status === "fail"
        ? `${c.red}✗${c.reset}`
        : r.status === "warn"
          ? `${c.yellow}!${c.reset}`
          : r.status === "skip"
            ? `${c.dim}−${c.reset}`
            : `${c.green}✓${c.reset}`;
    console.log(`  ${mark} ${r.name}  ${c.dim}${r.detail}${c.reset}`);
    if (r.suggestion) console.log(`      ${c.dim}${r.suggestion}${c.reset}`);
  }
  return fails === 0;
}
