/**
 * CLAUDE.md's "How each rule here is held" table: every rule names the code that holds it, or
 * says it is prose on purpose. A row that names a file which does not exist claims more than is
 * enforced, the failure ADR `enforced_by` exists to prevent (kit-research
 * `all-code-is-slop-inverse-pyramid-vs-kit`). AGENTS.md carries the same table through
 * `agent-instructions-parity.test.ts`.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HEADING = "## How each rule here is held";
const PATH_PREFIX = /^(src|scripts|docs|changes|contracts|\.github)\//;
const FILE_EXTENSION = /\.(ts|mjs|js|json|ya?ml|md|py|sh|ps1)$/;

interface Row {
  rule: string;
  holder: string;
  pr: string;
}

/** The rows of the table under HEADING, or null when the section is missing. */
function rulesTable(markdown: string): Row[] | null {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const start = lines.indexOf(HEADING);
  if (start === -1) return null;
  const rows: Row[] = [];
  for (const line of lines.slice(start + 1)) {
    if (line.startsWith("## ")) break;
    if (!line.startsWith("|") || /^\|\s*-/.test(line)) continue;
    const cells = line.slice(1, line.endsWith("|") ? -1 : undefined).split("|");
    const [rule = "", holder = "", pr = ""] = cells.map((cell) => cell.trim());
    if (rule === "Rule") continue;
    rows.push({ rule, holder, pr });
  }
  return rows;
}

/** Backticked tokens in `cell` that name a repository file: no space, a known folder or extension. */
function namedFiles(cell: string): string[] {
  return [...cell.matchAll(/`([^`]+)`/g)]
    .map((m) => m[1])
    .filter((t) => !/\s/.test(t) && (PATH_PREFIX.test(t) || FILE_EXTENSION.test(t)));
}

/** Why `row` is malformed, or null. `exists` is injected so a fixture needs no files. */
function rowProblem(row: Row, exists: (rel: string) => boolean): string | null {
  const missing = namedFiles(row.holder).filter((rel) => !exists(rel));
  if (missing.length > 0) return `"${row.rule}" names ${missing.join(", ")}, which does not exist`;
  const held =
    namedFiles(row.holder).length > 0 ||
    /^prose\b/.test(row.holder) ||
    /^held by #\d+ \(open\)/.test(row.holder);
  if (!held) {
    return `"${row.rule}": say what holds it (a file), "prose: …", or "held by #<n> (open)"`;
  }
  if (!/^(#\d+|on main|this PR)$/.test(row.pr)) {
    return `"${row.rule}": the PR column is "#<n>", "on main" or "this PR"`;
  }
  return null;
}

const FIXTURE = [
  "## Earlier",
  "",
  HEADING,
  "",
  "| Rule | What holds it | PR |",
  "|---|---|---|",
  "| Real | `src/real.test.ts` | on main |",
  "| Gone | `src/gone.test.ts`, `.github/workflows/ci.yml` | #12 |",
  "| Judged | prose: judgement | on main |",
  "| Waiting | held by #7 (open): lint `kit-portability/slash-path` | #7 |",
  "| Vague | a test somewhere | on main |",
  "",
  "## Later",
  "| Not | in the table | x |",
].join("\n");

describe("CLAUDE.md rules table", () => {
  it("flags a row that names a missing file or names no holder", () => {
    const rows = rulesTable(FIXTURE);
    assert.ok(rows);
    assert.deepEqual(
      rows.map((r) => r.rule),
      ["Real", "Gone", "Judged", "Waiting", "Vague"],
    );
    const exists = (rel: string) => rel !== "src/gone.test.ts";
    assert.deepEqual(
      rows.map((r) => rowProblem(r, exists)),
      [
        null,
        '"Gone" names src/gone.test.ts, which does not exist',
        null,
        null,
        '"Vague": say what holds it (a file), "prose: …", or "held by #<n> (open)"',
      ],
    );
    assert.equal(rulesTable("## Other\n"), null);
  });

  it("every row in this repository's CLAUDE.md names files that exist", () => {
    const rows = rulesTable(readFileSync(join(REPO_ROOT, "CLAUDE.md"), "utf8"));
    assert.ok(rows, `CLAUDE.md has no "${HEADING}" section`);
    assert.ok(rows.length >= 10, `expected the full table, found ${rows.length} row(s)`);
    const exists = (rel: string) => existsSync(join(REPO_ROOT, ...rel.split("/")));
    const problems = rows.map((r) => rowProblem(r, exists)).filter((p) => p !== null);
    assert.deepEqual(problems, [], "fix the row or the file it names in CLAUDE.md and AGENTS.md");
  });
});
