#!/usr/bin/env node
/**
 * Two rules on a pull request's text, checked by .github/workflows/pr-decision-lines.yml:
 *
 * 1. A pull request that changes a protected path (.github/kit-protected-paths.json) opens with four
 *    lines the owner decides from: for users, risk, not verified, judgement call. The owner merges
 *    every one of these, and a long description hid what was being asked (kit-research
 *    `hn-dont-want-your-claude-output-vs-kit`, B327).
 * 2. A pull request that changes a gate-bash module adds a row to contracts/gate-bypass-ledger.tsv, or
 *    says why not. A repaired bypass without its variants in the ledger comes back through one of them
 *    (kit-research `p2patch-variant-repair-vs-kit`, B324).
 *
 * It reads that the lines are there and not empty. Whether they are true is the reader's to judge.
 * Input: PR_BODY, PR_AUTHOR_TYPE and PR_FILES (one `<additions>\t<path>` per line) in the environment;
 * nothing from the pull request reaches a shell. A bot's pull request is not asked: its text is fixed.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const DECISION_LINES = ["For users", "Risk", "Not verified", "Judgement call"];
const LEDGER = "contracts/gate-bypass-ledger.tsv";
const GATE_MODULE = /^src\/(?:install-gate|gate-self-|gate-bash-)[\w-]*\.ts$/;
const NO_ROW = /^\*\*No ledger row:\*\*\s*\S.{9,}/m;

/** `<additions>\t<path>` lines as `{ additions, path }`; throws on a line it cannot read. */
export function parseFiles(text) {
  return text
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => {
      const m = /^(\d+)\t(.+)$/.exec(line);
      if (!m) throw new Error(`unreadable changed-file line: ${JSON.stringify(line)}`);
      return { additions: Number(m[1]), path: m[2] };
    });
}

/** The changed paths a rule of the protected-path file names. */
export function protectedPaths(files, rules) {
  const groups = Object.values(rules);
  return files
    .map((f) => f.path)
    .filter((p) =>
      groups.some((g) => g.exact.includes(p) || g.prefix.some((x) => p.startsWith(x))),
    );
}

/** The lines a reader sees: no blanks, and no HTML comment that opens a line, however many it spans. */
function visibleLines(body) {
  let inComment = false;
  return body.split("\n").flatMap((raw) => {
    const line = raw.trim();
    if (!inComment && !line.startsWith("<!--")) return line === "" ? [] : [line];
    inComment = !line.endsWith("-->");
    return [];
  });
}

/** What is wrong with the first four lines of `body`, or null. HTML comments and blanks are skipped. */
export function decisionLinesProblem(body) {
  const lines = visibleLines(body);
  for (const [i, name] of DECISION_LINES.entries()) {
    const start = `**${name}:**`;
    const line = lines[i] ?? "";
    if (!line.startsWith(start)) return `line ${i + 1} must start with "${start}"`;
    if (line.slice(start.length).trim() === "") return `"${start}" says nothing`;
  }
  return null;
}

/** Why a gate change needs a ledger row it does not have, or null. */
export function ledgerProblem(files, body) {
  const gates = files
    .map((f) => f.path)
    .filter((p) => GATE_MODULE.test(p) && !p.endsWith(".test.ts"));
  if (gates.length === 0) return null;
  if (files.some((f) => f.path === LEDGER && f.additions > 0)) return null;
  if (NO_ROW.test(body.replace(/\r/g, ""))) return null;
  return (
    `${gates.join(", ")} changed and ${LEDGER} got no new row. Add the command this closes and its ` +
    `variants, or write a line "**No ledger row:** <why>" in the description`
  );
}

/** Every problem with the pull request, as sentences. */
export function problems({ body, authorType, files, rules }) {
  if (authorType === "Bot") return [];
  const out = [];
  const paths = protectedPaths(files, rules);
  const card = paths.length > 0 ? decisionLinesProblem(body) : null;
  if (card) {
    const shown = paths.slice(0, 5).join(", ") + (paths.length > 5 ? ", …" : "");
    const want = DECISION_LINES.map((l) => `**${l}:**`).join(", ");
    out.push(
      `This pull request changes protected paths (${shown}), so its description must open with four lines: ${want}. Now ${card}`,
    );
  }
  const ledger = ledgerProblem(files, body);
  if (ledger) out.push(ledger);
  return out;
}

function main() {
  const rulesFile = join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    ".github",
    "kit-protected-paths.json",
  );
  const files = parseFiles(process.env.PR_FILES ?? "");
  if (files.length === 0) throw new Error("no changed files were read");
  const found = problems({
    body: process.env.PR_BODY ?? "",
    authorType: process.env.PR_AUTHOR_TYPE ?? "",
    files,
    rules: JSON.parse(readFileSync(rulesFile, "utf8")),
  });
  for (const problem of found) console.log(`::error title=PR description::${problem}`);
  if (found.length === 0) console.log("PR description: ok");
  return found.length === 0 ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = main();
  } catch (err) {
    console.log(`::error title=PR description not checked::${err.message}`);
    process.exitCode = 1;
  }
}
