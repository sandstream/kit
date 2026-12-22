import { z } from "zod";
import { findingEvidenceSchema } from "./finding-evidence.js";
import { validatedFindingFile } from "./reported-source-evidence.js";
import { defaultReadCommand, gitHead } from "./review-receipt-evidence.js";
import { redactSecrets } from "./utils/redactSecrets.js";

const name = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}$/);
const note = z
  .string()
  .trim()
  .min(1)
  .max(4000)
  .transform((value) => redactSecrets(value));
const finding = findingEvidenceSchema.extend({
  file: z
    .string()
    .refine(
      (file) =>
        !!validatedFindingFile(file) &&
        !/^(?:[a-z]:|\/)|\\/i.test(file) &&
        !file.split("/").some((part) => ["", ".", ".."].includes(part)),
    ),
  severity: z.enum(["low", "medium", "high", "critical"]),
  scenario: note,
  evidence: note,
});
const report = z.strictObject({
  schema: z.literal("kit-review-input/v1"),
  head: z.string().regex(/^[a-f0-9]{40}$/),
  focus: name,
  harness: name,
  model: name,
  inspected: note,
  limits: z.array(note),
  findings: z.array(finding),
  durationMs: z.number().int().nonnegative().optional(),
  costUsd: z.number().nonnegative().optional(),
});
type Report = z.infer<typeof report>;
type Finding = Report["findings"][number];

function parseReport(line: string, index: number): Report {
  let input: unknown;
  try {
    input = JSON.parse(line);
  } catch {
    throw new Error(`Invalid JSON on line ${index + 1}`);
  }
  const parsed = report.safeParse(input);
  if (!parsed.success) {
    const field = parsed.error.issues[0]?.path.join(".") || "record";
    throw new Error(`Invalid review on line ${index + 1} (${field})`);
  }
  return parsed.data;
}

export function compareReviews(input: string, head: string) {
  const reports = input.trim().split(/\r?\n/).map(parseReport);
  const focus = reports[0].focus;
  const reviewers = new Set<string>();
  const groups = new Map<
    string,
    {
      file: string;
      line: number;
      pattern: string;
      observations: (Pick<Finding, "severity" | "scenario" | "evidence"> & { reviewer: string })[];
    }
  >();
  const sources = reports.map(({ head: revision, focus: area, findings, ...source }) => {
    if (revision !== head || area !== focus)
      throw new Error("Every review must match HEAD and the same focus");
    const reviewer = JSON.stringify([source.harness, source.model]);
    if (reviewers.has(reviewer)) throw new Error("Duplicate harness and model");
    reviewers.add(reviewer);
    const id = String(reviewers.size);
    const seen = new Set<string>();
    for (const { file, line, pattern, ...observation } of findings) {
      const key = JSON.stringify([file, line, pattern]);
      if (seen.has(key)) throw new Error("Duplicate finding within one review");
      seen.add(key);
      const group = groups.get(key) ?? { file, line, pattern, observations: [] };
      group.observations.push({ reviewer: id, ...observation });
      groups.set(key, group);
    }
    return { id, ...source, reported: findings.length };
  });
  const findings = [...groups.values()];
  const shared = findings.filter((group) => group.observations.length > 1).length;
  return {
    schema: "kit-review-comparison/v1",
    head,
    focus,
    verification: "unverified",
    limited: sources.some((source) => source.limits.length > 0),
    distinctModels: new Set(sources.map((source) => source.model)).size,
    sources,
    shared,
    single: findings.length - shared,
    findings,
  };
}

async function readReports() {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    if (size > 1024 * 1024) throw new Error("Review input exceeds 1 MiB");
    chunks.push(bytes);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
}

export async function cmdReviewCompare(cwd: string): Promise<boolean> {
  if (process.stdin.isTTY || process.argv.slice(4).some((arg) => arg !== "--json")) {
    console.error("Usage: kit review compare [--json] < reports.jsonl");
    return false;
  }
  try {
    const input = await readReports();
    const result = compareReviews(input, gitHead(cwd, defaultReadCommand));
    console.log(JSON.stringify(result, null, process.argv.includes("--json") ? 0 : 2));
    return true;
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Cannot compare reports");
    return false;
  }
}
