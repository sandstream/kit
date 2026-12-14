import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import {
  auditCompositeAction,
  localActionPaths,
  isCompositeAction,
} from "./gha-composite-actions.js";
import { runGhaAudit } from "./gha-audit.js";

describe("gha-composite-actions", () => {
  it("extracts local ./… action references outside block scalars and rejects .. escapes", () => {
    const wf = [
      "on: push",
      "jobs:",
      "  build:",
      "    steps:",
      "      - uses: ./.github/actions/setup",
      "      - uses: './actions/deploy/'",
      "      - uses: ./../outside",
      "      - uses: actions/checkout@1d0ff469b7ec7b3cb9d8673fde0c81c44821de2a",
      "      - run: |",
      "          echo '- uses: ./.github/actions/in-run-block'",
    ].join("\n");
    assert.deepEqual(localActionPaths(wf), [".github/actions/setup", "actions/deploy"]);
  });

  it("audits unpinned actions, unpinned installs, and non-frozen installs in a composite action with exact lines", () => {
    const action = [
      "name: Setup",
      "runs:",
      "  using: composite",
      "  steps:",
      "    - uses: actions/checkout@v4",
      "    - shell: bash",
      "      run: npm install left-pad",
      "    - shell: bash",
      "      run: pnpm install",
    ].join("\n");
    assert.equal(isCompositeAction(action), true);
    const findings = auditCompositeAction(action, ".github/actions/setup/action.yml");
    assert.ok(
      findings.some(
        (f) =>
          f.name.includes("actions/checkout@v4") &&
          f.detail.startsWith(".github/actions/setup/action.yml:5:"),
      ),
      "expected unpinned action finding at line 5",
    );
    assert.ok(
      findings.some((f) => f.detail.includes(".github/actions/setup/action.yml:7")),
      "expected unpinned npm install finding at line 7",
    );
    assert.ok(
      findings.some((f) => f.detail.includes(".github/actions/setup/action.yml:9")),
      "expected non-frozen pnpm install finding at line 9",
    );
  });
});

describe("gha-composite-actions (runGhaAudit integration)", () => {
  it("follows nested local composite actions from runGhaAudit and handles cycles without looping", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gha-comp-"));
    try {
      mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
      mkdirSync(join(dir, ".github", "actions", "outer"), { recursive: true });
      mkdirSync(join(dir, ".github", "actions", "inner"), { recursive: true });

      writeFileSync(
        join(dir, ".github", "workflows", "ci.yml"),
        ["on: push", "jobs:", "  b:", "    steps:", "      - uses: ./.github/actions/outer"].join(
          "\n",
        ),
      );
      writeFileSync(
        join(dir, ".github", "actions", "outer", "action.yml"),
        [
          "name: Outer",
          "runs:",
          "  using: composite",
          "  steps:",
          "    - uses: ./.github/actions/inner",
        ].join("\n"),
      );
      writeFileSync(
        join(dir, ".github", "actions", "inner", "action.yaml"),
        [
          "name: Inner",
          "runs:",
          "  using: composite",
          "  steps:",
          "    - uses: ./.github/actions/outer",
          "    - uses: tj-actions/changed-files@main",
        ].join("\n"),
      );

      const results = runGhaAudit(dir);
      assert.ok(
        results.some(
          (r) =>
            r.name.includes("tj-actions/changed-files@main") &&
            r.detail.includes(".github/actions/inner/action.yaml:6"),
        ),
        `expected nested composite finding, got: ${JSON.stringify(results.map((r) => [r.name, r.detail]))}`,
      );
    } finally {
      rmTemp(dir);
    }
  });
});

describe("gha-composite-actions (pass and missing-manifest cases)", () => {
  it("passes cleanly when a referenced composite action has only safe pinned steps", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gha-comp-ok-"));
    try {
      mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
      mkdirSync(join(dir, ".github", "actions", "safe"), { recursive: true });
      writeFileSync(
        join(dir, ".github", "workflows", "ci.yml"),
        "on: push\njobs:\n  b:\n    steps:\n      - uses: ./.github/actions/safe\n",
      );
      writeFileSync(
        join(dir, ".github", "actions", "safe", "action.yml"),
        [
          "name: Safe",
          "runs:",
          "  using: composite",
          "  steps:",
          "    - uses: actions/checkout@1d0ff469b7ec7b3cb9d8673fde0c81c44821de2a",
          "    - shell: bash",
          "      run: node ./scripts/check.mjs",
        ].join("\n"),
      );
      const results = runGhaAudit(dir);
      assert.equal(results.length, 1);
      assert.equal(results[0].status, "pass");
    } finally {
      rmTemp(dir);
    }
  });

  it("emits a scanner-health warn when a referenced local action directory has no action.yml", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gha-comp-miss-"));
    try {
      mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
      writeFileSync(
        join(dir, ".github", "workflows", "ci.yml"),
        "on: push\njobs:\n  b:\n    steps:\n      - uses: ./.github/actions/missing\n",
      );
      const results = runGhaAudit(dir);
      assert.ok(results.some((r) => r.status === "warn" && /not audited/.test(r.detail)));
      assert.ok(!results.some((r) => r.status === "pass"));
    } finally {
      rmTemp(dir);
    }
  });
});
