/**
 * `kit check` row `instruction-file invisible characters`, beside `instruction-file secrets`: the
 * lines of an agent's instruction files that hold text a person cannot see
 * (`src/instruction-invisible.ts`). `gate-env` refuses such a write by an agent; this row finds the
 * ones that came another way: a shell command, a pull, a paste.
 *
 * It reads kit's one instruction-file list, so it covers Claude Code, Codex, Cursor, Gemini CLI,
 * Copilot and Windsurf alike. It warns: the character is certain, what it is for is not.
 */
import { join } from "node:path";
import { invisibleLines } from "./instruction-invisible.js";
import { discoverInstructionFiles, readInstructionFile } from "./instruction-scan-files.js";
import type { SecurityCheckResult } from "./security-types.js";

const BASE = { category: "governance", name: "instruction-file invisible characters" } as const;
const SHOWN = 10;

export function checkInstructionInvisible(root: string): SecurityCheckResult {
  const { files, coverageGaps } = discoverInstructionFiles(root);
  if (files.length === 0 && coverageGaps.length === 0)
    return { ...BASE, status: "skip", detail: "no agent instruction files in the project" };
  const gaps = coverageGaps.map((g) => `${g.path} (${g.reason})`);
  const hits: string[] = [];
  for (const file of files) {
    const text = readInstructionFile(join(root, ...file.split("/")));
    if (text === null) gaps.push(file);
    else hits.push(...invisibleLines(text).map((l) => `${file}:${l.line} ${l.codes.join(", ")}`));
  }
  const note = gaps.length ? `; scan incomplete, not read: ${gaps.join(", ")}` : "";
  const partial = gaps.length ? { scanIncomplete: true as const } : {};
  if (hits.length === 0) {
    const status = gaps.length ? "warn" : "pass";
    return { ...BASE, ...partial, status, detail: `none in ${files.length} file(s)${note}` };
  }
  return {
    ...BASE,
    ...partial,
    status: "warn",
    severity: "medium",
    hasFindings: true,
    detail: `${hits.length} line(s) hold characters a person cannot see but an agent reads${note}`,
    files: hits.slice(0, SHOWN),
    suggestion:
      "Find out who added each line, then retype it without the characters. An editor that shows invisible characters, or `kit triage instructions <file>`, shows where they are.",
  };
}
