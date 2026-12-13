/**
 * `kit posture [--json]`: what this repository forbids today (src/posture.ts). Read-only and
 * deterministic, for a person signing off risk or compliance. Exit 0 unless the report cannot be
 * built; a rule that is not in force is listed and marked, not failed.
 */
import { readPosture, type PostureReport } from "../posture.js";
import { configHomeLine } from "../posture-config-home.js";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";

export function renderPosture(
  report: PostureReport,
  env: Record<string, unknown> = process.env,
): string {
  const s = report.sources;
  const lines = [
    `${c.bold}What this repository forbids today${c.reset}`,
    `${c.dim}.kit.toml: ${s.kit_toml} · signed profile: ${s.profile} · protected paths: ${s.protected_paths}${c.reset}`,
    ...(report.config_homes ?? []).map((h) => `${c.yellow}${configHomeLine(h, env)}${c.reset}`),
    "",
  ];
  if (report.items.length === 0) lines.push("  Nothing is forbidden by kit in this repository.");
  for (const item of report.items) {
    const mark = item.in_force
      ? `${c.green}in force${c.reset}`
      : `${c.yellow}not in force${c.reset}`;
    lines.push(`  ${mark}  ${item.forbids}`);
    lines.push(
      `    ${c.dim}${item.source} · ${item.file}${item.key ? ` · ${item.key}` : ""}${c.reset}`,
    );
    if (item.values?.length) lines.push(`    ${c.dim}${item.values.join(", ")}${c.reset}`);
    if (item.reason) lines.push(`    ${c.dim}${item.reason}${c.reset}`);
  }
  return lines.join("\n");
}

export async function cmdPosture(): Promise<boolean> {
  const report = await readPosture(process.cwd());
  if (hasFlag(process.argv, "--json")) console.log(JSON.stringify(report, null, 2));
  else console.log(renderPosture(report));
  return true;
}
