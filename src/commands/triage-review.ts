/**
 * `kit triage review [--json] [--enforce] [--since <date>]`: re-check every triage PASS in
 * `.kit-triage.jsonl` against today's evidence (src/triage-review.ts).
 *
 * Exit status: with `--enforce`, non-zero on any `false-pass`, `missed-known` or
 * `withdrawn-date-unknown` row. Without it,
 * zero unless the ledger exists and cannot be read, or the arguments are wrong.
 */
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { c } from "../utils/colors.js";
import { flagValue, GLOBAL_FLAGS, hasFlag, rejectUnknownFlags } from "../utils/flags.js";
import { defaultCoolingDeps, fetchRegistryDoc } from "../triage-cooling.js";
import type { ReviewDeps } from "../triage-review-evidence.js";
import { FLAGGED, renderReview, reviewLedger } from "../triage-review.js";
import { TRIAGE_LOG_FILE } from "../triage-receipt.js";

const USAGE = "Usage: kit triage review [--json] [--enforce] [--since <YYYY-MM-DD>]";
const FLAGS = ["--json", "--enforce", "--since", ...GLOBAL_FLAGS];

const defaultReviewDeps: ReviewDeps = {
  ...defaultCoolingDeps,
  getDoc: (url) => fetchRegistryDoc(url),
};

function fail(msg: string): false {
  console.error(`${c.red}kit triage review: ${msg}${c.reset}`);
  return false;
}

/** The ledger text, "" when there is none, or null when it exists and cannot be read. */
async function readLedger(path: string): Promise<string | null> {
  try {
    return await readFile(path, "utf8");
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? "" : null;
  }
}

export async function cmdTriageReview(
  args: string[],
  deps: ReviewDeps = defaultReviewDeps,
  cwd: string = process.cwd(),
): Promise<boolean> {
  if (rejectUnknownFlags("kit triage review", FLAGS, ["", "", "triage", "review", ...args])) {
    return false;
  }
  const sinceArg = flagValue(args, "--since");
  const since = sinceArg === undefined ? undefined : Date.parse(sinceArg);
  if (sinceArg !== undefined && (since === undefined || Number.isNaN(since))) {
    return fail(`--since needs a date such as 2026-11-01\n${USAGE}`);
  }
  const text = await readLedger(resolve(cwd, TRIAGE_LOG_FILE));
  if (text === null) return fail(`${TRIAGE_LOG_FILE} exists but could not be read`);
  const report = await reviewLedger(text, deps, await deps.airGap(cwd), since);
  if (hasFlag(args, "--json")) {
    console.log(JSON.stringify({ ledger: TRIAGE_LOG_FILE, ...report }, null, 2));
  } else {
    for (const line of renderReview(report, TRIAGE_LOG_FILE)) console.log(line);
  }
  const flagged = FLAGGED.reduce((n, cls) => n + report.counts[cls], 0);
  return !(hasFlag(args, "--enforce") && flagged > 0);
}
