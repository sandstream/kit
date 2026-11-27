import { z } from "zod";
import { findingEvidenceSchema } from "./finding-evidence.js";
import { reportedLocationSchema, validatedFindingFile } from "./reported-source-evidence.js";
import type { PrescanFinding } from "./security-prescan.js";

function safeGitPath(value: string): boolean {
  return (
    validatedFindingFile(value) !== undefined &&
    !/^(?:\/|[a-z]:)|\\/i.test(value) &&
    value.split("/").every((part) => part !== "" && part !== "." && part !== "..")
  );
}

const occurrenceLocation = reportedLocationSchema.extend({
  file: z.string().refine(safeGitPath),
  pattern: findingEvidenceSchema.shape.pattern,
});

const occurrenceSource = z.strictObject({
  severity: z.literal("critical").optional(),
  revision: z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i),
  evidence: z.strictObject({
    status: z.literal("located"),
    locations: z.tuple([occurrenceLocation]),
  }),
});
const occurrenceSources = z.array(occurrenceSource).nonempty();

type OccurrenceSource = z.infer<typeof occurrenceSource>;

function occurrences(row: PrescanFinding): OccurrenceSource[] | undefined {
  const sources = occurrenceSources.safeParse(row.findingSources);
  if (!sources.success) return undefined;
  const count = row.expectedReportedFindingCount;
  return count === undefined || count === sources.data.length ? sources.data : undefined;
}

function identity({ revision, evidence }: OccurrenceSource): string {
  const { file, line, pattern } = evidence.locations[0];
  return JSON.stringify([revision.toLowerCase(), file, line, pattern]);
}

function project(
  row: PrescanFinding,
  findingSources: OccurrenceSource[],
): PrescanFinding | undefined {
  if (!findingSources.length) return undefined;
  return { ...row, findingSources, expectedReportedFindingCount: findingSources.length };
}

function matchPrevious(previous: OccurrenceSource[], latest: OccurrenceSource[]) {
  const previousByIdentity = new Map<string, { indices: number[]; used: number }>();
  for (const [index, source] of previous.entries()) {
    const key = identity(source);
    const group = previousByIdentity.get(key) ?? { indices: [], used: 0 };
    group.indices.push(index);
    previousByIdentity.set(key, group);
  }
  const matched = new Set<number>();
  const added: OccurrenceSource[] = [];
  const unchanged: OccurrenceSource[] = [];
  for (const source of latest) {
    const group = previousByIdentity.get(identity(source));
    if (group && group.used < group.indices.length) {
      matched.add(group.indices[group.used++]);
      unchanged.push(source);
    } else {
      added.push(source);
    }
  }
  return { added, unchanged, absent: previous.filter((_, index) => !matched.has(index)) };
}

/** Compare occurrences only. A caller must independently verify coverage before reporting absences. */
export function splitGitleaksOccurrences(
  before: PrescanFinding,
  after: PrescanFinding,
): { added?: PrescanFinding; unchanged?: PrescanFinding; absent?: PrescanFinding } | undefined {
  if (
    before.repo !== after.repo ||
    before.category !== "secret-leak" ||
    after.category !== "secret-leak"
  )
    return undefined;
  const previous = occurrences(before);
  const latest = occurrences(after);
  if (!previous || !latest) return undefined;
  const { added, unchanged, absent } = matchPrevious(previous, latest);
  return {
    added: project(after, added),
    unchanged: project(after, unchanged),
    absent: project(before, absent),
  };
}
