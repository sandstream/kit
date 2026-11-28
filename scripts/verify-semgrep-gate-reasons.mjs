import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { sanitizeDisplayText } from "../dist/display-text.js";
import { falsePositiveMarkSchema } from "../dist/finding-evidence.js";
import { pairedSemgrepOutput } from "../dist/scan-semgrep-coverage.js";
import {
  semgrepReasonKey,
  semgrepReasonLanguage,
  semgrepReasonTargetSchema,
  verifiedSemgrepReason,
} from "../dist/semgrep-reason-evidence.js";

const [sarifPath, snapshotManifest] = process.argv.slice(2);
const native = readFileSync(0, "utf8");
const sarif = readFileSync(sarifPath, "utf8");
const snapshots = JSON.parse(readFileSync(snapshotManifest, "utf8"));
const { evidence, markCandidates } = pairedSemgrepOutput(process.cwd(), native, sarif);
const parseSource = (source) => new TextDecoder("utf-8", { fatal: true }).decode(source);

function syntax(path, language) {
  const result = spawnSync("semgrep", ["show", "dump-cst", language, path], {
    encoding: "utf8",
    timeout: 20_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  return result.status === 0 && !result.stderr.trim() ? result.stdout : "";
}

function reasonedOccurrences(rules) {
  const counts = new Map();
  for (const rule of rules) counts.set(rule, (counts.get(rule) ?? 0) + 1);
  const parsed = new Map();
  const reasoned = new Map();
  for (const { target } of markCandidates) {
    if (!target || counts.get(target.rule) !== 1 || !Object.hasOwn(snapshots, target.file))
      continue;
    if (!parsed.has(target.file)) {
      const path = snapshots[target.file];
      parsed.set(target.file, {
        text: parseSource(readFileSync(path)),
        tree: syntax(path, semgrepReasonLanguage(target.file)),
      });
    }
    const { text, tree } = parsed.get(target.file);
    const reason = verifiedSemgrepReason(text, target, tree);
    if (!reason) continue;
    const visible = falsePositiveMarkSchema.safeParse({
      reason: sanitizeDisplayText(reason.reason),
    });
    if (visible.success) {
      reasoned.set(semgrepReasonKey(target), { commentLine: reason.commentLine, ...visible.data });
    }
  }
  return reasoned;
}

function matchedReasons() {
  const { results, time } = JSON.parse(native);
  const reasons = reasonedOccurrences(time.rules);
  return results.flatMap((row, index) => {
    const target = semgrepReasonTargetSchema.safeParse({
      file: row?.path,
      rule: row?.check_id,
      line: row?.start?.line,
      column: row?.start?.col,
      endLine: row?.end?.line,
      endColumn: row?.end?.col,
    });
    if (!target.success) return [];
    const reason = reasons.get(semgrepReasonKey(target.data));
    return reason ? [{ index, ...reason }] : [];
  });
}

console.log(JSON.stringify(evidence.status === "complete" ? matchedReasons() : []));
