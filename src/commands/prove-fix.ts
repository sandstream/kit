/**
 * `kit prove-fix` — CLI wrapper for deterministic red-on-base / green-on-head fix verification.
 */
import { proveFix } from "../prove-fix.js";
import { c } from "../utils/colors.js";
import { flagValue, hasFlag } from "../utils/flags.js";

export async function cmdProveFix(argv: readonly string[] = process.argv): Promise<boolean> {
  const baseRef = flagValue(argv, "--base") ?? "HEAD~1";
  const testArg = flagValue(argv, "--test");
  const command = flagValue(argv, "--cmd");
  const testFiles = testArg
    ? testArg
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;

  const report = await proveFix({
    cwd: process.cwd(),
    baseRef,
    testFiles,
    command,
  });

  if (hasFlag(argv, "--json")) {
    console.log(JSON.stringify(report, null, 2));
    return report.proved;
  }

  const icon = report.proved ? `${c.green}✓${c.reset}` : `${c.red}✗${c.reset}`;
  console.log(`${icon} ${report.reason}`);
  if (report.testFiles.length > 0) {
    console.log(`  ${c.dim}tests:${c.reset} ${report.testFiles.join(", ")}`);
  }
  return report.proved;
}
