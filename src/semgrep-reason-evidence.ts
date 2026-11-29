import { extname } from "node:path";
import { z } from "zod";
import { falsePositiveMarkSchema } from "./finding-evidence.js";
import { validatedFindingFile } from "./reported-source-evidence.js";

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

function precedingComment(source: string, target: SemgrepReasonTarget) {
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
  const parsed = falsePositiveMarkSchema.safeParse({ reason: match[2] });
  if (!parsed.success) return undefined;
  const first = source.indexOf(candidate);
  return source.indexOf(candidate, first + 1) === -1
    ? { comment: candidate, reason: parsed.data.reason }
    : undefined;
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

export function verifiedSemgrepReason(source: string, target: SemgrepReasonTarget, cst: string) {
  const matched = precedingComment(source, target);
  if (!matched || /^\s*(?:ERROR|Error|MISSING)(?:[\s:(]|$)/m.test(cst)) return undefined;
  const token = cstToken(matched.comment);
  const lines = cst.split("\n");
  const matching = lines.filter((line, index) => line === "comment:" && lines[index + 1] === token);
  return matching.length === 1
    ? { commentLine: target.line - 1, reason: matched.reason }
    : undefined;
}

export function verifiedSemgrepReasonLine(
  source: string,
  target: SemgrepReasonTarget,
  cst: string,
): number | undefined {
  return verifiedSemgrepReason(source, target, cst)?.commentLine;
}
