import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  checkLinterConfigWeakening,
  detectLinterWeakeningFromDiff,
  isLinterConfigPath,
} from "./standards-linter-weakening.js";

describe("isLinterConfigPath", () => {
  it("recognizes canonical linter and tsconfig paths and ignores normal source files", () => {
    assert.equal(isLinterConfigPath("eslint.config.js"), true);
    assert.equal(isLinterConfigPath("packages/web/tsconfig.build.json"), true);
    assert.equal(isLinterConfigPath("ruff.toml"), true);
    assert.equal(isLinterConfigPath(".oxlintrc.json"), true);
    assert.equal(isLinterConfigPath("src/app.ts"), false);
  });
});

describe("detectLinterWeakeningFromDiff", () => {
  it("flags rules turned off, TypeScript strictness lowered, and thresholds raised", () => {
    const diff = [
      "diff --git a/eslint.config.js b/eslint.config.js",
      "@@ -10,2 +10,3 @@",
      '-  "complexity": ["warn", 15],',
      '+  "complexity": ["warn", 30],',
      '+  "no-console": "off",',
      "diff --git a/tsconfig.json b/tsconfig.json",
      "@@ -4,1 +4,1 @@",
      '-    "strict": true,',
      '+    "strict": false,',
      "diff --git a/src/app.ts b/src/app.ts",
      "@@ -1,1 +1,1 @@",
      '+const x = { strict: false, rule: "off" };',
    ].join("\n");
    const hits = detectLinterWeakeningFromDiff(diff);
    assert.equal(hits.length, 3);
    assert.match(hits[0].reason, /threshold relaxed \(15 -> 30\)/);
    assert.match(hits[1].reason, /set to off\/0/);
    assert.match(hits[2].reason, /TypeScript strictness flag set to false/);
  });

  it("ignores tightening thresholds or unrelated source edits", () => {
    const diff = [
      "diff --git a/eslint.config.js b/eslint.config.js",
      "@@ -10,1 +10,1 @@",
      '-  "complexity": ["warn", 20],',
      '+  "complexity": ["warn", 15],',
    ].join("\n");
    assert.deepEqual(detectLinterWeakeningFromDiff(diff), []);
  });
});

describe("checkLinterConfigWeakening", () => {
  it("warns by default and fails under --enforce when weakening is detected", async () => {
    const diff = [
      "diff --git a/ruff.toml b/ruff.toml",
      "@@ -1,0 +1,1 @@",
      '+ignore = ["E501"]',
    ].join("\n");
    const warnRes = await checkLinterConfigWeakening({ cwd: ".", diffText: diff, enforce: false });
    assert.equal(warnRes.status, "warn");
    const failRes = await checkLinterConfigWeakening({ cwd: ".", diffText: diff, enforce: true });
    assert.equal(failRes.status, "fail");
    const cleanRes = await checkLinterConfigWeakening({ cwd: ".", diffText: "", enforce: true });
    assert.equal(cleanRes.status, "pass");
  });
});
