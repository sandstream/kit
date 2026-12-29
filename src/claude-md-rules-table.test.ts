/**
 * CLAUDE.md's "How each rule here is held" table: every rule names the code that holds it, or
 * says it is prose on purpose. A row that names a file which does not exist claims more than is
 * enforced, the failure ADR `enforced_by` exists to prevent (kit-research
 * `all-code-is-slop-inverse-pyramid-vs-kit`). AGENTS.md carries the same table through
 * `agent-instructions-parity.test.ts`.
 *
 * The PR column names the pull request: `#<n>` or `on main`. `this PR` is refused outright: it is
 * only true while the row's own PR is open, and once merged it names nothing (kit-research
 * `agents-md-ignored-relevance-vs-kit` G5 found one merged row still saying it). A holder
 * `held by #<n> (open)` is refused once local history holds the merge of #<n> (a merge commit or a
 * squash subject ending `(#<n>)`). That needs no network; a shallow clone without the merge finds
 * nothing and passes, so the full-history CI job is the one that catches it.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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

/** True when local history holds the merge of PR #`n`. No network: a shallow clone answers false. */
function mergedLocally(n: number): boolean {
  try {
    const out = execFileSync(
      "git",
      [
        "log",
        "-n",
        "1",
        "--format=%h",
        "-E",
        `--grep=^Merge pull request #${n} `,
        `--grep=\\(#${n}\\)$`,
        "HEAD",
      ],
      { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
    );
    return out.trim() !== "";
  } catch {
    return false;
  }
}

interface Probes {
  exists: (rel: string) => boolean;
  merged: (pr: number) => boolean;
}

/** Why `row` is malformed, or null. The probes are injected so a fixture needs no files or history. */
function rowProblem(row: Row, { exists, merged }: Probes): string | null {
  const missing = namedFiles(row.holder).filter((rel) => !exists(rel));
  if (missing.length > 0) return `"${row.rule}" names ${missing.join(", ")}, which does not exist`;
  const waiting = /^held by #(\d+) \(open\)/.exec(row.holder);
  const held = namedFiles(row.holder).length > 0 || /^prose\b/.test(row.holder) || waiting !== null;
  if (!held) {
    return `"${row.rule}": say what holds it (a file), "prose: …", or "held by #<n> (open)"`;
  }
  if (waiting && merged(Number(waiting[1]))) {
    return `"${row.rule}": #${waiting[1]} is merged, so name the file that holds the rule instead of "held by #${waiting[1]} (open)"`;
  }
  if (row.pr === "this PR") {
    return `"${row.rule}": the PR column says "this PR", which names nothing once merged: write its number`;
  }
  if (!/^(#\d+|on main)$/.test(row.pr)) {
    return `"${row.rule}": the PR column is "#<n>" or "on main"`;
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
  "| Fresh | `src/real.test.ts` | this PR |",
  "| Landed | held by #9 (open): a gate | #9 |",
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
      ["Real", "Gone", "Judged", "Waiting", "Vague", "Fresh", "Landed"],
    );
    const exists = (rel: string) => rel !== "src/gone.test.ts";
    const merged = (pr: number) => pr === 9;
    assert.deepEqual(
      rows.map((r) => rowProblem(r, { exists, merged })),
      [
        null,
        '"Gone" names src/gone.test.ts, which does not exist',
        null,
        null,
        '"Vague": say what holds it (a file), "prose: …", or "held by #<n> (open)"',
        '"Fresh": the PR column says "this PR", which names nothing once merged: write its number',
        '"Landed": #9 is merged, so name the file that holds the rule instead of "held by #9 (open)"',
      ],
    );
    assert.equal(rulesTable("## Other\n"), null);
  });

  it("reads a merge from local history, when that history is present", (t) => {
    try {
      // The merge of #1308, which added the "owner merges" row; a shallow clone may not reach it.
      execFileSync("git", ["merge-base", "--is-ancestor", "6c3802fc", "HEAD"], {
        cwd: REPO_ROOT,
        stdio: "ignore",
      });
    } catch {
      t.skip("shallow clone: the merge of #1308 is not in local history");
      return;
    }
    assert.equal(mergedLocally(1308), true);
    assert.equal(mergedLocally(9_999_999), false);
  });

  it("every row in this repository's CLAUDE.md names files that exist and a PR by number", () => {
    const rows = rulesTable(readFileSync(join(REPO_ROOT, "CLAUDE.md"), "utf8"));
    assert.ok(rows, `CLAUDE.md has no "${HEADING}" section`);
    assert.ok(rows.length >= 10, `expected the full table, found ${rows.length} row(s)`);
    const exists = (rel: string) => existsSync(join(REPO_ROOT, ...rel.split("/")));
    const probes = { exists, merged: mergedLocally };
    const problems = rows.map((r) => rowProblem(r, probes)).filter((p) => p !== null);
    assert.deepEqual(problems, [], "fix the row or the file it names in CLAUDE.md and AGENTS.md");
  });
});
