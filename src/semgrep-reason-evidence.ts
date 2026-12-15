import { extname } from "node:path";
import { z } from "zod";
import { falsePositiveMarkSchema } from "./finding-evidence.js";
import { semgrepReportedMark, type SemgrepReportedMark } from "./semgrep-reported-marks.js";
import { validatedFindingFile, type SourceEvidence } from "./reported-source-evidence.js";

const languages: Readonly<Record<string, string>> = {
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".ts": "typescript",
  ".mts": "typescript",
  ".cts": "typescript",
  ".py": "python",
};

export function semgrepReasonLanguage(file: string): string | undefined {
  return languages[extname(file)];
}

const position = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
export const semgrepReasonTargetSchema = z.strictObject({
  file: z.string().refine((file) => validReasonPath(file) && !!semgrepReasonLanguage(file)),
  rule: z.string().regex(/^[a-z\d][a-z\d._/-]{0,255}$/i),
  line: position.min(2),
  column: position,
  endLine: position,
  endColumn: position,
});

export type SemgrepReasonTarget = z.infer<typeof semgrepReasonTargetSchema>;
export type SemgrepReasonEvidence =
  | {
      status: "verified";
      scope: "retained-recheck";
      comment: { file: string; line: number; pattern: string };
    }
  | {
      status: "unverified";
      cause:
        | "unsupported-profile"
        | "ineligible-occurrence"
        | "recheck-unavailable"
        | "unattributed-comment";
    };

export function validReasonPath(file: string): boolean {
  return (
    !!validatedFindingFile(file) &&
    !/[\\:]/.test(file) &&
    !file.split("/").some((part) => part === "" || part === "." || part === "..")
  );
}

export function semgrepReasonKey(target: SemgrepReasonTarget): string {
  const { file, rule, line, column, endLine, endColumn } = target;
  return JSON.stringify([file, rule, line, column, endLine, endColumn]);
}

function precedingComment(source: string, target: SemgrepReasonTarget): string | undefined {
  const lines = source.split(/\r?\n/);
  const candidate = lines[target.line - 2]?.trimStart();
  const finding = lines[target.line - 1];
  if (!candidate || finding === undefined || /nosem/i.test(finding)) return undefined;
  const marker = semgrepReasonLanguage(target.file) === "python" ? "#" : "//";
  if (!candidate.startsWith(marker)) return undefined;
  const match = /^\s*nosemgrep:\s*([\w./-]+)[ \t]+--[ \t]+([^\r\n]{1,512})$/.exec(
    candidate.slice(marker.length),
  );
  if (match?.[1] !== target.rule) return undefined;
  if (!falsePositiveMarkSchema.safeParse({ reason: match[2] }).success) return undefined;
  const first = source.indexOf(candidate);
  return source.indexOf(candidate, first + 1) === -1 ? candidate : undefined;
}

// Semgrep's CST renderer uses OCaml string literals and decimal UTF-8 byte escapes.
function cstToken(text: string): string {
  const known: Readonly<Record<number, string>> = {
    8: "b",
    9: "t",
    10: "n",
    13: "r",
    34: '"',
    92: "\\",
  };
  const encoded = Array.from(Buffer.from(text), (byte) => {
    if (known[byte]) return "\\" + known[byte];
    if (byte >= 32 && byte <= 126) return String.fromCharCode(byte);
    return "\\" + String(byte).padStart(3, "0");
  });
  return '"' + encoded.join("") + '"';
}

export function verifiedSemgrepReasonLine(
  source: string,
  target: SemgrepReasonTarget,
  cst: string,
): number | undefined {
  const comment = precedingComment(source, target);
  if (!comment || /^\s*(?:ERROR|Error|MISSING)(?:[\s:(]|$)/m.test(cst)) return undefined;
  const token = cstToken(comment);
  const lines = cst.split("\n");
  const matching = lines.filter((line, index) => line === "comment:" && lines[index + 1] === token);
  return matching.length === 1 ? target.line - 1 : undefined;
}

export type SemgrepReasonCandidate = { mark: SemgrepReportedMark; target?: SemgrepReasonTarget };

type ObservedMark = {
  id: string;
  source: SourceEvidence;
  marked: boolean;
  reasonEligible?: boolean;
  line?: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
};

function reasonTarget(match: ObservedMark): SemgrepReasonTarget | undefined {
  const file = match.source.status === "located" ? match.source.locations[0].file : undefined;
  const { id, line, column, endLine, endColumn } = match;
  const target = semgrepReasonTargetSchema.safeParse({
    file,
    rule: id,
    line,
    column,
    endLine,
    endColumn,
  });
  return target.success ? target.data : undefined;
}

function reportMark({ id, source }: ObservedMark): SemgrepReportedMark {
  const position = source.status === "located" ? source.locations[0] : undefined;
  const file = position?.file ?? source.reported?.find((label) => label.file)?.file;
  return semgrepReportedMark(file, position?.line, id);
}

export function semgrepMarkCandidates(matches: ObservedMark[]): SemgrepReasonCandidate[] {
  if (!matches.some(({ marked }) => marked)) return [];
  const counts = new Map<string, number>();
  const observations = matches.map((match) => {
    const target = reasonTarget(match);
    if (target) {
      const identity = semgrepReasonKey(target);
      counts.set(identity, (counts.get(identity) ?? 0) + 1);
    }
    return { match, target };
  });
  return observations
    .filter(({ match }) => match.marked)
    .map(({ match, target }) => ({
      mark: reportMark(match),
      target:
        match.reasonEligible && target && counts.get(semgrepReasonKey(target)) === 1
          ? target
          : undefined,
    }));
}
