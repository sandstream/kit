/**
 * A specific linter that is installed but ran and failed is not reported as "not installed".
 *
 * In a project linted with biome (no eslint config), eslint 10 exits 2 with "ESLint couldn't find
 * an eslint.config.* file" on stderr and nothing on stdout. kit's row said "eslint not installed",
 * with eslint 10.15.0 on PATH (kit-research review-loop-scope-creep-vs-kit, follow-up 2026-12-14).
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { checkStandardsSpecific } from "./check-standards-specific.js";
import { linterRunFailure } from "./standards-specific-run-failure.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ESLINT_STDERR =
  "\nOops! Something went wrong! :(\n\nESLint: 10.15.0\n\nESLint couldn't find an eslint.config.* file.\n\nFrom ESLint v9.0.0, the default configuration file is now eslint.config.*.\n";

// The fixture linter is a `#!` script, which Windows does not start through `execFile`.
const posixOnly =
  process.platform === "win32" ? "a #! fixture linter does not start on Windows" : false;

describe("linterRunFailure", () => {
  it("names the exit code and the first lines of stderr", () => {
    const issue = linterRunFailure("eslint", {
      stdout: "",
      stderr: ESLINT_STDERR,
      exitCode: 2,
      ok: false,
    });
    assert.match(issue ?? "", /^eslint ran and exited 2 without a report: /);
    assert.match(issue ?? "", /ESLint couldn't find an eslint\.config\.\* file\./);
    assert.doesNotMatch(issue ?? "", /not installed|\n/);
  });

  it("says that a linter ran out of time, not that it exited", () => {
    const res = { stdout: "", stderr: "", exitCode: 1, ok: false, timedOut: true };
    assert.equal(linterRunFailure("eslint", res), "eslint did not finish within the time limit");
  });

  it("leaves a process that never started to the not-installed wording", () => {
    const res = {
      stdout: "",
      stderr: "spawn EACCES",
      exitCode: 1,
      ok: false,
      didNotStart: true as const,
    };
    assert.equal(linterRunFailure("eslint", res), undefined);
  });

  it("strips control characters and caps the length", () => {
    const issue = linterRunFailure("tool", {
      stdout: "",
      stderr: `\u001b[31m${"x".repeat(500)}\u001b[0m`,
      exitCode: 1,
      ok: false,
    });
    assert.ok((issue ?? "").length < 320, issue);
    assert.doesNotMatch(issue ?? "", /\u001b/);
  });
});

describe("checkStandardsSpecific: an installed linter that failed", () => {
  it("says it ran and failed, not that it is not installed", { skip: posixOnly }, async () => {
    const project = realpathSync(mkdtempSync(join(tmpdir(), "kit-specific-failed-")));
    try {
      const bin = join(project, "node_modules", ".bin");
      mkdirSync(bin, { recursive: true });
      const script = `#!${process.execPath}\nprocess.stderr.write(${JSON.stringify(ESLINT_STDERR)});\nprocess.exit(2);\n`;
      writeFileSync(join(bin, "eslint"), script, { mode: 0o755 });
      const rows = await checkStandardsSpecific({
        cwd: project,
        language: "typescript",
        enabled: { tsc: false },
        enforce: true,
      });
      const eslint = rows.find((row) => row.name === "typescript: eslint");
      assert.equal(
        eslint?.status,
        "fail",
        "a linter that produced no evidence still fails --enforce",
      );
      assert.equal(eslint?.didNotRun, true);
      assert.doesNotMatch(eslint?.detail ?? "", /not installed/);
      assert.match(eslint?.detail ?? "", /exited 2 .*eslint\.config/);
    } finally {
      rmTemp(project);
    }
  });

  it("still says not installed when there is no binary", async () => {
    const rows = await checkStandardsSpecific({
      language: "rust",
      scan: {
        language: "rust",
        runs: [{ spec: { id: "clippy", label: "cargo clippy" }, findings: [], didNotRun: true }],
      },
    });
    assert.match(rows[0].detail, /cargo clippy not installed/);
  });
});
