import { parse, TomlDate } from "smol-toml";
import type { PolicyAgentWritesConfig } from "./config.js";
import { reportedPositionOrLabels, type FindingSource } from "./reported-source-evidence.js";
import { markTomlStringValues } from "./toml-string-source.js";

type UnknownOp = { vendor: string; op: string };

function parsedWrites(text: string): Record<string, unknown> | undefined {
  try {
    const policy = parse(text).policy;
    if (!policy || typeof policy !== "object" || !("agent_writes" in policy)) return undefined;
    const writes = policy.agent_writes;
    return writes &&
      typeof writes === "object" &&
      !Array.isArray(writes) &&
      !(writes instanceof TomlDate)
      ? writes
      : undefined;
  } catch {
    return undefined;
  }
}

/** Only an equivalent array with markers at the same indexes verifies physical lines. */
function evidencedLines(config: string, writes: PolicyAgentWritesConfig, unknown: UnknownOp[]) {
  const values = new Set(unknown.map(({ op }) => op));
  const reserved = new Set(Object.values(writes).flat());
  const { text, marks } = markTomlStringValues(config, values, reserved);
  const witnessed = marks.size ? parsedWrites(text) : undefined;
  const result = new Map<string, Array<number | undefined>>();
  if (!witnessed) return result;
  for (const [vendor, ops] of Object.entries(writes)) {
    const array = Object.hasOwn(witnessed, vendor) ? witnessed[vendor] : undefined;
    if (!Array.isArray(array) || array.length !== ops.length) continue;
    const lines = array.map((value, index) => {
      const mark = typeof value === "string" ? marks.get(value) : undefined;
      return mark?.value === ops[index] ? mark?.line : undefined;
    });
    if (array.every((value, index) => value === ops[index] || lines[index] !== undefined))
      result.set(vendor, lines);
  }
  return result;
}

export function policyFindingEvidence(
  writes: PolicyAgentWritesConfig,
  unknown: UnknownOp[],
  content: string,
) {
  const lines = evidencedLines(content, writes, unknown);
  const searched = new Map<string, number>();
  let located = 0;
  const findingSources = unknown.map<FindingSource>(({ vendor, op }) => {
    const index = writes[vendor].indexOf(op, searched.get(vendor) ?? 0);
    if (index >= 0) searched.set(vendor, index + 1);
    const evidence = reportedPositionOrLabels(
      ".kit.toml",
      lines.get(vendor)?.[index],
      "policy-agent-write-unknown-op",
    );
    if (evidence.status === "located") located++;
    return { severity: "medium", evidence };
  });
  return {
    hasFindings: true as const,
    expectedLocatedFindingCount: located,
    expectedReportedFindingCount: findingSources.length - located,
    findingSources,
  };
}
