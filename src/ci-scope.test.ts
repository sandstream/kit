import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ROOT = join(import.meta.dirname, "..");
const { diffChangedFiles, isProseOnlyPath, needsSecondaryMatrix, parseScopeArgs } = (await import(
  pathToFileURL(join(ROOT, "scripts", "ci-scope.mjs")).href
)) as {
  diffChangedFiles: (base: string, head: string, cwd?: string) => string[] | null;
  isProseOnlyPath: (rawPath: string) => boolean;
  needsSecondaryMatrix: (input: {
    eventName?: string;
    changedFiles?: readonly string[] | null;
    focused?: boolean;
  }) => boolean;
  parseScopeArgs: (argv: readonly string[]) => {
    eventName: string;
    base: string;
    head: string;
    focused: boolean;
  };
};

describe("ci-scope: prose-only path classification", () => {
  it("accepts root documentation, docs/** markdown and changelog fragments", () => {
    for (const file of [
      "README.md",
      "AGENTS.md",
      "CLAUDE.md",
      "GEMINI.md",
      "CHANGELOG.md",
      "CONTRIBUTING.md",
      "SECURITY.md",
      "docs/COMMANDS.md",
      "docs/adr/0014-each-area-has-a-decision-owner.md",
      "docs/plans/2026-11-03-kit-modules-plan.md",
      "changes/ci-fast-lanes.md",
      "docs\\plans\\windows-separators.md",
    ]) {
      assert.equal(isProseOnlyPath(file), true, `expected prose-only: ${file}`);
    }
  });

  it("rejects source, scripts, skills, plugins, workflows, configs and traversal paths", () => {
    for (const file of [
      "",
      "src/cli.ts",
      "src/README.md",
      "packages/adapter-sdk/README.md",
      "skills/kit/SKILL.md",
      "plugins/kit-health/README.md",
      "scripts/ci-scope.mjs",
      ".github/workflows/ci.yml",
      ".github/PULL_REQUEST_TEMPLATE.md",
      "docs/diagram.svg",
      "docs/../src/cli.ts",
      "/docs/COMMANDS.md",
      "changes/nested/entry.md",
      "package.json",
    ]) {
      assert.equal(isProseOnlyPath(file), false, `expected code/config: ${file}`);
    }
  });
});

describe("ci-scope: needsSecondaryMatrix fail-closed decision", () => {
  it("skips secondary matrices only on non-empty prose-only pull requests", () => {
    assert.equal(
      needsSecondaryMatrix({
        eventName: "pull_request",
        changedFiles: ["docs/adr/0014-owner.md", "AGENTS.md", "CLAUDE.md"],
      }),
      false,
    );
  });

  it("fails closed on code, skills, non-PR events, focused runs and missing or empty diffs", () => {
    const prose = ["docs/COMMANDS.md"];
    assert.equal(
      needsSecondaryMatrix({ eventName: "pull_request", changedFiles: [...prose, "src/cli.ts"] }),
      true,
    );
    assert.equal(
      needsSecondaryMatrix({ eventName: "pull_request", changedFiles: ["skills/kit/SKILL.md"] }),
      true,
    );
    assert.equal(needsSecondaryMatrix({ eventName: "push", changedFiles: prose }), true);
    assert.equal(
      needsSecondaryMatrix({ eventName: "workflow_dispatch", changedFiles: prose }),
      true,
    );
    assert.equal(
      needsSecondaryMatrix({ eventName: "pull_request", changedFiles: prose, focused: true }),
      true,
    );
    assert.equal(needsSecondaryMatrix({ eventName: "pull_request", changedFiles: null }), true);
    assert.equal(needsSecondaryMatrix({ eventName: "pull_request", changedFiles: [] }), true);
  });
});

describe("ci-scope: git diff and workflow wiring", () => {
  it("parses CLI arguments and reads NUL-delimited git diff between two commits", (t) => {
    assert.deepEqual(
      parseScopeArgs([
        "--event",
        "pull_request",
        "--base",
        "a",
        "--head",
        "b",
        "--focused",
        "true",
      ]),
      { eventName: "pull_request", base: "a", head: "b", focused: true },
    );
    assert.equal(diffChangedFiles("origin/main", "HEAD"), null);
    const repo = mkdtempSync(join(tmpdir(), "kit-ci-scope-"));
    t.after(() => rmTemp(repo));
    const git = (...args: string[]) =>
      execFileSync("git", args, { cwd: repo, encoding: "utf8" }).trim();
    git("init");
    git("config", "user.email", "test@example.invalid");
    git("config", "user.name", "Test");
    git("config", "commit.gpgsign", "false");
    writeFileSync(join(repo, "README.md"), "# one\n");
    git("add", "README.md");
    git("commit", "-m", "init");
    const base = git("rev-parse", "HEAD");
    writeFileSync(join(repo, "README.md"), "# two\n");
    git("add", "README.md");
    git("commit", "-m", "docs");
    const head = git("rev-parse", "HEAD");
    assert.deepEqual(diffChangedFiles(base, head, repo), ["README.md"]);
  });

  it("wires 8 Windows shards, 6 Linux shards, shared dist artifacts and PR-only concurrency", () => {
    const win = readFileSync(join(ROOT, ".github", "workflows", "windows.yml"), "utf8");
    const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
    assert.match(win, /shard:\s*\[1, 2, 3, 4, 5, 6, 7, 8\]/);
    assert.match(win, /KIT_TEST_SHARD:\s*\$\{\{\s*matrix\.shard\s*\}\}\/8/);
    assert.match(win, /name:\s*windows-compiled-dist/);
    assert.match(win, /KIT_TEST_CONCURRENCY:\s*"3"/);
    assert.match(ci, /shard:\s*\[1, 2, 3, 4, 5, 6\]/);
    assert.match(ci, /KIT_TEST_SHARD:\s*\$\{\{\s*matrix\.shard\s*\}\}\/6/);
    assert.match(ci, /name:\s*linux-compiled-dist/);
    assert.match(win, /cancel-in-progress:\s*\$\{\{\s*github\.event_name == 'pull_request'\s*\}\}/);
    assert.match(ci, /cancel-in-progress:\s*\$\{\{\s*github\.event_name == 'pull_request'\s*\}\}/);
  });
});
