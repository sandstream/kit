import { parse, TomlDate } from "smol-toml";
import type { PolicyAgentWritesConfig } from "./config.js";
import { reportedPositionOrLabels, type FindingSource } from "./reported-source-evidence.js";

type UnknownOp = { vendor: string; op: string };
type Candidate = { op: string; start: number; end: number; line: number };

function quotedEnd(text: string, start: number): number | undefined {
  const quote = text[start];
  const delimiter = text.startsWith(quote.repeat(3), start) ? quote.repeat(3) : quote;
  for (let end = start + delimiter.length; end < text.length; end++) {
    if (quote === '"' && text[end] === "\\") {
      end++;
      continue;
    }
    if (!text.startsWith(delimiter, end)) continue;
    end += delimiter.length;
    if (delimiter.length > 1) while (text[end] === quote) end++;
    return end;
  }
  return undefined;
}

function parseValue(text: string): string | undefined {
  try {
    const { value } = parse("value = " + text);
    return typeof value === "string" ? value : undefined;
  } catch {
    return undefined;
  }
}

function candidates(text: string, ops: ReadonlySet<string>): Candidate[] {
  const tokens = /#[^\r\n]*|["']/g;
  const keySuffix = /[ \t]*[.=]/y;
  const tableHeader = /\uFEFF?[ \t]*\[/y;
  const result: Candidate[] = [];
  let startOfLine = 0;
  let nextLine = text.indexOf("\n");
  let line = 1;
  for (let match = tokens.exec(text); match; match = tokens.exec(text)) {
    if (match[0].startsWith("#")) continue;
    const start = match.index;
    const end = quotedEnd(text, start);
    if (end === undefined) break;
    tokens.lastIndex = end;
    while (nextLine !== -1 && nextLine < start) {
      startOfLine = nextLine + 1;
      nextLine = text.indexOf("\n", startOfLine);
      line++;
    }
    tableHeader.lastIndex = startOfLine;
    keySuffix.lastIndex = end;
    if (tableHeader.test(text) || keySuffix.test(text)) continue;
    const op = parseValue(text.slice(start, end));
    if (op !== undefined && ops.has(op)) result.push({ op, start, end, line });
  }
  return result;
}

function markedConfig(text: string, replacements: Candidate[], reserved: Set<string>) {
  const marks = new Map<string, Candidate>();
  const parts: string[] = [];
  let cursor = 0;
  let id = 0;
  for (const candidate of replacements) {
    let mark: string;
    do mark = "__kit_policy_source_" + id++;
    while (reserved.has(mark));
    marks.set(mark, candidate);
    parts.push(text.slice(cursor, candidate.start), JSON.stringify(mark));
    cursor = candidate.end;
  }
  parts.push(text.slice(cursor));
  return { text: parts.join(""), marks };
}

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
  const { text, marks } = markedConfig(config, candidates(config, values), reserved);
  const witnessed = marks.size ? parsedWrites(text) : undefined;
  const result = new Map<string, Array<number | undefined>>();
  if (!witnessed) return result;
  for (const [vendor, ops] of Object.entries(writes)) {
    const array = Object.hasOwn(witnessed, vendor) ? witnessed[vendor] : undefined;
    if (!Array.isArray(array) || array.length !== ops.length) continue;
    const lines = array.map((value, index) => {
      const mark = typeof value === "string" ? marks.get(value) : undefined;
      return mark?.op === ops[index] ? mark?.line : undefined;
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
