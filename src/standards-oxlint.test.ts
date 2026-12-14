import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OXLINT_SPEC, parseOxlintJson, shouldRunOxlint } from "./standards-oxlint.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const ok = (stdout: string, exitCode = 1): ExecResult => ({
  ok: exitCode === 0,
  exitCode,
  stdout,
  stderr: "",
});

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-oxlint-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("parseOxlintJson", () => {
  it("extracts diagnostics with span line, rule code, filename, and message", () => {
    const payload = JSON.stringify({
      diagnostics: [
        {
          message: "Unexpected console statement.",
          code: "eslint(no-console)",
          severity: "warning",
          filename: "src/app.ts",
          labels: [{ span: { offset: 12, length: 7, line: 4, column: 3 } }],
        },
        {
          message: "Unused variable.",
          code: "eslint(no-unused-vars)",
          filename: "src/util.ts",
          labels: [],
        },
      ],
    });
    const findings = parseOxlintJson(ok(payload));
    assert.equal(findings.length, 2);
    assert.deepEqual(findings[0], {
      file: "src/app.ts",
      line: 4,
      rule: "eslint(no-console)",
      message: "Unexpected console statement.",
    });
    assert.deepEqual(findings[1], {
      file: "src/util.ts",
      line: undefined,
      rule: "eslint(no-unused-vars)",
      message: "Unused variable.",
    });
  });

  it("returns empty array on malformed JSON or empty diagnostics", () => {
    assert.deepEqual(parseOxlintJson(ok("not json")), []);
    assert.deepEqual(parseOxlintJson(ok('{"diagnostics":[]}', 0)), []);
  });
});

describe("shouldRunOxlint", () => {
  it("stays off for repos without oxlint config or dependency", () => {
    withTempDir((dir) => {
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({ devDependencies: { eslint: "9" } }),
      );
      assert.equal(shouldRunOxlint(dir), false);
    });
  });

  it("activates when .oxlintrc.json or oxlint devDependency is present", () => {
    withTempDir((dir) => {
      writeFileSync(join(dir, ".oxlintrc.json"), "{}");
      assert.equal(shouldRunOxlint(dir), true);
    });
    withTempDir((dir) => {
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({ devDependencies: { oxlint: "0.15" } }),
      );
      assert.equal(shouldRunOxlint(dir), true);
    });
    withTempDir((dir) => {
      mkdirSync(join(dir, "node_modules", ".bin"), { recursive: true });
      writeFileSync(join(dir, "node_modules", ".bin", "oxlint"), "#!/bin/sh\n");
      assert.equal(shouldRunOxlint(dir), true);
    });
  });

  it("honors explicit [standards.typescript] oxlint override", () => {
    withTempDir((dir) => {
      assert.equal(shouldRunOxlint(dir, { oxlint: true }), true);
      writeFileSync(join(dir, ".oxlintrc.json"), "{}");
      assert.equal(shouldRunOxlint(dir, { oxlint: false }), false);
    });
  });
});

describe("OXLINT_SPEC", () => {
  it("declares deterministic json report invocation", () => {
    assert.equal(OXLINT_SPEC.id, "oxlint");
    assert.equal(OXLINT_SPEC.bin, "oxlint");
    assert.deepEqual(OXLINT_SPEC.args, ["--format", "json", "."]);
  });
});
