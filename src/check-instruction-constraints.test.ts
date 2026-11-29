/**
 * `kit check --category security` carries the two instruction-constraint rows (kit-research
 * shrink-anything-vs-kit): a rule naming a deleted file, and a rule line dropped since HEAD.
 * Both warn and never fail.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkAgentConfig } from "./check-agent-config.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const GIT = [
  "-c",
  "user.name=kit",
  "-c",
  "user.email=kit@example.invalid",
  "-c",
  "commit.gpgsign=false",
];
function git(root: string, ...args: string[]): string {
  const result = spawnSync("git", ["-C", root, ...GIT, ...args], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr || args.join(" "));
  return result.stdout.trim();
}

const RULES = "# Rules\n- Never edit `src/generated/schema.ts` by hand.\n- Never push to `main`.\n";

function project(t: { after(fn: () => void): void }): { root: string; home: string } {
  const base = mkdtempSync(join(tmpdir(), "kit-check-constraints-"));
  t.after(() => rmTemp(base));
  const root = join(base, "project");
  const home = join(base, "home");
  mkdirSync(join(root, "src", "generated"), { recursive: true });
  mkdirSync(home);
  writeFileSync(join(root, "AGENTS.md"), RULES);
  writeFileSync(join(root, "src", "generated", "schema.ts"), "export const s = 1;\n");
  git(root, "init", "-q");
  git(root, "add", "-A");
  git(root, "commit", "-q", "-m", "init");
  return { root, home };
}

const row = <T extends { name: string }>(rows: T[], name: string) =>
  rows.find((r) => r.name === name);

describe("kit check: instruction constraints", () => {
  it("passes both rows on a clean tree", async (t) => {
    const { root, home } = project(t);
    const rows = await checkAgentConfig(root, home, {});
    assert.equal(row(rows, "instruction rules naming missing code")?.status, "pass");
    assert.equal(row(rows, "instruction rules removed since HEAD")?.status, "pass");
  });

  it("warns on a rule naming a deleted file and on a dropped rule line", async (t) => {
    const { root, home } = project(t);
    rmSync(join(root, "src", "generated", "schema.ts"));
    writeFileSync(
      join(root, "AGENTS.md"),
      "# Rules\n- Never edit `src/generated/schema.ts` by hand.\n",
    );
    const rows = await checkAgentConfig(root, home, {});
    const missing = row(rows, "instruction rules naming missing code");
    assert.equal(missing?.status, "warn");
    assert.deepEqual(missing?.files, [
      "AGENTS.md:2 `src/generated/schema.ts` (deleted, still in git history)",
    ]);
    const removed = row(rows, "instruction rules removed since HEAD");
    assert.equal(removed?.status, "warn");
    assert.deepEqual(removed?.files, ["AGENTS.md:3 removed: - Never push to `main`."]);
    assert.ok(missing);
    assert.ok(removed);
    const current = checkFindingEvidence(missing);
    const historical = checkFindingEvidence(removed);
    for (const result of [current, historical]) {
      assert.equal(result.hasFindings, true);
      assert.equal(result.didNotRun, undefined);
      assert.equal(result.scanIncomplete, undefined);
    }
    assert.deepEqual(current.findingSources, [
      {
        severity: "low",
        evidence: {
          status: "located",
          locations: [
            { file: "AGENTS.md", line: 2, pattern: "instruction-rule-reference-missing" },
          ],
        },
      },
    ]);
    assert.deepEqual(historical.findingSources, [
      {
        severity: "low",
        revision: git(root, "rev-parse", "HEAD"),
        evidence: {
          status: "located",
          locations: [{ file: "AGENTS.md", line: 3, pattern: "instruction-rule-removed" }],
        },
      },
    ]);
  });
});

describe("kit check: nested instruction provenance", () => {
  it("uses a Git-root-relative file for a historical source in a nested project", async (t) => {
    const { root, home } = project(t);
    const nested = join(root, "packages", "app");
    mkdirSync(nested, { recursive: true });
    const nestedFile = join(nested, "AGENTS.md");
    writeFileSync(nestedFile, "# App rules\n\n- Always reread the policy.\n");
    git(root, "add", "--", "packages/app/AGENTS.md");
    git(root, "commit", "-q", "-m", "add nested instructions");
    const revision = git(root, "rev-parse", "HEAD");
    writeFileSync(nestedFile, "# App rules\n");

    const removed = row(
      await checkAgentConfig(nested, home, {}),
      "instruction rules removed since HEAD",
    );
    assert.ok(removed);
    assert.deepEqual(removed.findingSources, [
      {
        severity: "low",
        revision,
        evidence: {
          status: "located",
          locations: [
            { file: "packages/app/AGENTS.md", line: 3, pattern: "instruction-rule-removed" },
          ],
        },
      },
    ]);
    assert.deepEqual(removed.files, ["AGENTS.md:3 removed: - Always reread the policy."]);
    assert.equal(
      git(root, "show", revision + ":packages/app/AGENTS.md").split("\n")[2],
      "- Always reread the policy.",
    );
  });
});
