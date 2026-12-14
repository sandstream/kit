import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runStandardsGate } from "./standards-run.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

async function withoutToolPath<T>(run: () => Promise<T>): Promise<T> {
  const previous = process.env.PATH;
  process.env.PATH = "";
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env.PATH;
    else process.env.PATH = previous;
  }
}

// A bare TS project with no linters installed: every gate is a setup gap, so the
// score is over gates that RAN (0), findings/failed are 0, and ok stays true — the
// P5 "setup gaps aren't failures" contract.
describe("standards-run — summary separates setup gaps from findings", () => {
  it("all-gap repo → ok, zero findings, gaps counted separately", async () => {
    const repo = mkdtempSync(join(tmpdir(), "kit-srun-"));
    const prevBaseline = process.env.KIT_BASELINE_FILE;
    try {
      writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "x", version: "1.0.0" }));
      writeFileSync(join(repo, "index.ts"), "export const x = 1;\n");
      const r = await withoutToolPath(() => runStandardsGate({ cwd: repo, category: "general" }));
      // lizard/jscpd/scc absent here → 3 setup gaps, none ran.
      assert.equal(r.summary.setupGaps >= 1, true);
      assert.equal(r.summary.findings, 0);
      assert.equal(r.summary.failed, 0);
      assert.equal(r.ok, true, "setup gaps do not fail the gate by default");
    } finally {
      if (prevBaseline === undefined) delete process.env.KIT_BASELINE_FILE;
      else process.env.KIT_BASELINE_FILE = prevBaseline;
      rmTemp(repo);
    }
  });

  it("--enforce turns setup gaps into a failing gate", async () => {
    const repo = mkdtempSync(join(tmpdir(), "kit-srun2-"));
    try {
      writeFileSync(join(repo, "index.ts"), "export const x = 1;\n");
      const r = await withoutToolPath(() =>
        runStandardsGate({ cwd: repo, category: "general", enforce: true }),
      );
      assert.equal(r.ok, false, "setup gaps fail closed under --enforce");
      assert.equal(r.summary.failed >= 1, true);
    } finally {
      rmTemp(repo);
    }
  });

  it("an unknown category still returns a well-formed envelope", async () => {
    const repo = mkdtempSync(join(tmpdir(), "kit-srun3-"));
    try {
      const r = await runStandardsGate({ cwd: repo, category: "nonsense" });
      // no dimension matches "nonsense" → no checks, trivially ok.
      assert.equal(r.ok, true);
      assert.equal(r.checks.length, 0);
      assert.equal(r.summary.score, "0/0");
    } finally {
      rmTemp(repo);
    }
  });
});

// kit-research review-loop-scope-creep-vs-kit, follow-up 2026-12-14: tsc and mypy run at the
// project's own strictness, so `strict: false` turned their findings into a pass with no row
// saying why. The specific dimension now carries a row that reads the setting.
describe("standards-run — type strictness row", () => {
  const row = (r: Awaited<ReturnType<typeof runStandardsGate>>, name: string) =>
    r.checks.find((c) => c.name === name);

  it("a tsconfig.json with strict: false warns and names the file and setting", async () => {
    const repo = mkdtempSync(join(tmpdir(), "kit-srun-strict-"));
    try {
      writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "x", version: "1.0.0" }));
      writeFileSync(join(repo, "tsconfig.json"), '{ "compilerOptions": { "strict": false } }\n');
      writeFileSync(join(repo, "index.ts"), "export const x = 1;\n");
      const r = await withoutToolPath(() =>
        runStandardsGate({ cwd: repo, category: "typescript", enforce: true }),
      );
      const strict = row(r, "typescript: type strictness");
      assert.equal(strict?.status, "warn", "warns, never fails, under --enforce");
      assert.equal(strict?.severity, "medium");
      assert.match(strict?.files?.[0] ?? "", /^tsconfig\.json: strict = false/);
    } finally {
      rmTemp(repo);
    }
  });

  it("mypy strict = false in pyproject.toml warns; strict = true passes", async () => {
    const repo = mkdtempSync(join(tmpdir(), "kit-srun-mypy-"));
    try {
      writeFileSync(
        join(repo, "pyproject.toml"),
        '[project]\nname = "x"\n[tool.mypy]\nstrict = false\n',
      );
      writeFileSync(join(repo, "app.py"), "x = 1\n");
      const loose = await withoutToolPath(() =>
        runStandardsGate({ cwd: repo, category: "python" }),
      );
      assert.match(
        row(loose, "python: type strictness")?.files?.[0] ?? "",
        /pyproject\.toml: strict = false/,
      );
      writeFileSync(
        join(repo, "pyproject.toml"),
        '[project]\nname = "x"\n[tool.mypy]\nstrict = true\n',
      );
      const strict = await withoutToolPath(() =>
        runStandardsGate({ cwd: repo, category: "python" }),
      );
      assert.equal(row(strict, "python: type strictness")?.status, "pass");
    } finally {
      rmTemp(repo);
    }
  });
});
