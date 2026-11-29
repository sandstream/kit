import { tmpdir } from "node:os";
import { isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { isReadOnlyMode } from "./read-only-mode.js";
import type { SemgrepReportedMark } from "./semgrep-reported-marks.js";
import {
  semgrepReasonTargetSchema,
  type SemgrepReasonEvidence,
  type SemgrepReasonTarget,
} from "./semgrep-reason-evidence.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";
import { parseJsonObject } from "./utils/json-object.js";

const absolute = z.string().max(4096).refine(isAbsolute);
export const semgrepReasonRequestSchema = z.strictObject({
  root: absolute,
  config: z.string().min(1).max(4096),
  preserveRuleIds: z.boolean(),
  runtime: absolute,
  digest: z.string().regex(/^[a-f\d]{64}$/),
  targets: z.array(semgrepReasonTargetSchema).min(1).max(8),
});
export type SemgrepReasonRequest = z.infer<typeof semgrepReasonRequestSchema>;

type Candidate = { mark: SemgrepReportedMark; target?: SemgrepReasonTarget };
type Cause = Extract<SemgrepReasonEvidence, { status: "unverified" }>["cause"];
const response = z.strictObject({ lines: z.array(z.number().int().positive().nullable()).max(8) });

function unverified(mark: SemgrepReportedMark, cause: Cause): SemgrepReportedMark {
  return { ...mark, reasonEvidence: { status: "unverified", cause } };
}

async function recheck(request: SemgrepReasonRequest): Promise<(number | null)[] | undefined> {
  const worker = fileURLToPath(new URL("./semgrep-reason-worker.js", import.meta.url));
  const result = await execFileNoThrow(process.execPath, [worker, JSON.stringify(request)], {
    cwd: request.root,
    env: { LANG: "C", TMPDIR: tmpdir(), PATH: "/usr/bin:/bin:/usr/sbin:/sbin" },
    timeout: 240_000,
    maxBuffer: 16 * 1024,
  });
  if (!result.ok || result.stderr.trim()) return undefined;
  const data = parseJsonObject(Buffer.from(result.stdout), 16 * 1024);
  const parsed = response.safeParse("value" in data ? data.value : undefined);
  return parsed.success && parsed.data.lines.length === request.targets.length
    ? parsed.data.lines
    : undefined;
}

function attachReason(candidate: Candidate, line: number | null | undefined): SemgrepReportedMark {
  const { mark, target } = candidate;
  if (!target) return unverified(mark, "ineligible-occurrence");
  if (line !== target.line - 1) return unverified(mark, "unattributed-comment");
  return {
    ...mark,
    reasonEvidence: {
      status: "verified",
      scope: "retained-recheck",
      comment: { file: target.file, line, pattern: target.rule },
    },
  };
}

/** Adds evidence from an independent recheck. The original scan and its mark stay active. */
export async function attachSemgrepReasons(
  root: string,
  args: string[],
  candidates: Candidate[],
  ready: boolean,
): Promise<SemgrepReportedMark[]> {
  const { KIT_SEMGREP_REASON_SNAPSHOT: runtime, KIT_SEMGREP_REASON_SHA256: digest } = process.env;
  if (runtime === undefined && digest === undefined) return candidates.map(({ mark }) => mark);
  if (process.platform !== "darwin" || process.arch !== "arm64" || isReadOnlyMode())
    return candidates.map(({ mark }) => unverified(mark, "unsupported-profile"));
  const targets = candidates.flatMap(({ target }) => (target ? [target] : []));
  if (targets.length === 0)
    return candidates.map(({ mark }) => unverified(mark, "ineligible-occurrence"));
  const request = semgrepReasonRequestSchema.safeParse({
    root,
    config: args[1] === "--config" ? args[2] : undefined,
    preserveRuleIds: args.includes("--no-rewrite-rule-ids"),
    runtime,
    digest,
    targets,
  });
  if (!ready || !request.success)
    return candidates.map(({ mark }) => unverified(mark, "recheck-unavailable"));
  const lines = await recheck(request.data);
  if (!lines) return candidates.map(({ mark }) => unverified(mark, "recheck-unavailable"));
  let next = 0;
  return candidates.map((candidate) =>
    attachReason(candidate, candidate.target ? lines[next++] : undefined),
  );
}
