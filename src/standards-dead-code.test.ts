import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  isOptionalLinter,
  parseKnipJson,
  parseVultureOutput,
  VULTURE_MIN_CONFIDENCE,
} from "./standards-dead-code.js";
import {
  checkStandardsSpecific,
  scanSpecific,
  type SpecificScanResult,
} from "./check-standards-specific.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const out = (stdout: string, exitCode = 1): ExecResult => ({
  stdout,
  stderr: "",
  exitCode,
  ok: exitCode === 0,
});

// Shape-only fixture, built from knip's documented `--reporter json` output (read as data; knip is
// not installed or run here). Names are neutral.
const KNIP_REPORT = JSON.stringify({
  files: ["src/orphan.ts"],
  issues: [
    {
      file: "package.json",
      owners: [],
      dependencies: [{ name: "left-pad", line: 6, col: 6, pos: 120 }],
      devDependencies: ["old-tool"],
      unlisted: [{ name: "not-dead-code" }],
      exports: [],
      types: [],
      duplicates: [],
    },
    {
      file: "src/names.ts",
      owners: [],
      dependencies: [],
      unresolved: [{ name: "./missing", line: 2, col: 1, pos: 10 }],
      exports: [{ name: "unusedHelper", line: 3, col: 17, pos: 40 }],
      types: [{ name: "UnusedShape", line: 9, col: 13, pos: 120 }],
      enumMembers: { Colour: [{ name: "Teal", line: 14, col: 3, pos: 200 }] },
      classMembers: { Store: [{ name: "flush", line: 20, col: 3, pos: 300 }] },
      duplicates: [],
    },
    { file: "src/orphan.ts", files: [{ name: "src/orphan.ts" }], exports: [] },
  ],
});

describe("parseKnipJson", () => {
  it("reads unused files, dependencies, exports, types and members", () => {
    const f = parseKnipJson(out(KNIP_REPORT));
    const rules = f.map((x) => `${x.file}#${x.rule}`).sort();
    assert.deepEqual(rules, [
      "package.json#dependencies:left-pad",
      "package.json#devDependencies:old-tool",
      "src/names.ts#classMembers:Store.flush",
      "src/names.ts#enumMembers:Colour.Teal",
      "src/names.ts#exports:unusedHelper",
      "src/names.ts#types:UnusedShape",
      "src/orphan.ts#files",
    ]);
    const helper = f.find((x) => x.rule === "exports:unusedHelper");
    assert.equal(helper?.line, 3);
    assert.equal(helper?.message, "unused export unusedHelper");
  });

  it("leaves unlisted and unresolved imports to eslint and tsc", () => {
    const f = parseKnipJson(out(KNIP_REPORT));
    assert.ok(!f.some((x) => /not-dead-code|missing/.test(x.rule ?? "")));
  });

  it("an empty report and output that is not JSON give no findings", () => {
    assert.deepEqual(parseKnipJson(out(JSON.stringify({ files: [], issues: [] }), 0)), []);
    assert.deepEqual(parseKnipJson(out("ERROR: could not load the configuration")), []);
  });
});

// Shape-only, from vulture's documented text output (vulture is not installed or run here).
const VULTURE_REPORT = [
  "app/names.py:3: unused function 'unused_helper' (60% confidence)",
  "app/names.py:1: unused import 'os' (90% confidence)",
  "app/models.py:12: unused class 'Draft' (60% confidence, 4 lines)",
  "app/main.py:30: unreachable code after 'return' (100% confidence)",
  "not a finding line",
].join("\n");

describe("parseVultureOutput", () => {
  it("reads file, line, kind, name and confidence", () => {
    const f = parseVultureOutput(out(VULTURE_REPORT, 3));
    assert.equal(f.length, 4);
    assert.deepEqual(f[0], {
      file: "app/names.py",
      line: 3,
      rule: "unused-function:unused_helper",
      message: "unused function 'unused_helper' (60% confidence)",
    });
    assert.equal(f[2].rule, "unused-class:Draft");
    assert.equal(f[3].rule, "unreachable-code-after:return");
  });

  it("asks vulture for the 60% findings, where unused functions and classes sit", () => {
    // vulture rates unused functions, classes and variables at 60%; a floor of 80 would drop them all.
    assert.equal(VULTURE_MIN_CONFIDENCE, 60);
  });
});

describe("dead-code linters in the specific gate", () => {
  it("knip runs for typescript and vulture for python, unless switched off", async () => {
    const ts = await scanSpecific(process.cwd(), "typescript", { eslint: false, tsc: false });
    assert.deepEqual(
      ts.runs.map((r) => r.spec.id),
      ["knip"],
    );
    const py = await scanSpecific(process.cwd(), "python", { ruff: false, mypy: false });
    assert.deepEqual(
      py.runs.map((r) => r.spec.id),
      ["vulture"],
    );
    const off = await scanSpecific(process.cwd(), "python", {
      ruff: false,
      mypy: false,
      vulture: false,
    });
    assert.deepEqual(off.runs, []);
  });
});

describe("dead-code rows: optional by default, required with `= true`", () => {
  const missing: SpecificScanResult = {
    language: "typescript",
    runs: [{ spec: { id: "knip", label: "knip (dead code)" }, findings: [], didNotRun: true }],
  };

  it("a missing optional tool is a visible 'not checked' row that --enforce does not fail", async () => {
    const [row] = await checkStandardsSpecific({
      language: "typescript",
      scan: missing,
      enforce: true,
    });
    assert.equal(row.name, "typescript: knip (dead code)");
    assert.equal(row.status, "skip");
    assert.equal(row.didNotRun, undefined);
    assert.match(row.detail, /not checked/);
    assert.match(row.detail, /knip = true/);
  });

  it("an optional tool that ran and failed says so, and still does not fail --enforce", async () => {
    const issue = "knip (dead code) ran and exited 2 without a report: no config";
    const failed: SpecificScanResult = {
      language: "typescript",
      runs: [{ ...missing.runs[0], issue }],
    };
    const [row] = await checkStandardsSpecific({
      language: "typescript",
      scan: failed,
      enforce: true,
    });
    assert.equal(row.status, "skip");
    assert.match(row.detail, /^not checked: knip \(dead code\) ran and exited 2/);
  });

  it("`knip = true` makes a missing knip a setup gap that --enforce fails", async () => {
    const [row] = await checkStandardsSpecific({
      language: "typescript",
      scan: missing,
      enforce: true,
      enabled: { knip: true },
    });
    assert.equal(row.status, "fail");
    assert.equal(row.didNotRun, true);
  });

  const found: SpecificScanResult = {
    language: "python",
    runs: [
      {
        spec: { id: "vulture", label: "vulture (dead code)" },
        findings: parseVultureOutput(out(VULTURE_REPORT, 3)),
        didNotRun: false,
      },
    ],
  };

  it("optional findings warn under --enforce and say how to make them gate", async () => {
    const [row] = await checkStandardsSpecific({ language: "python", scan: found, enforce: true });
    assert.equal(row.status, "warn");
    assert.match(row.detail, /4 new finding\(s\)/);
    assert.match(row.detail, /vulture = true/);
    assert.ok(row.files?.some((l) => l.includes("app/names.py:3 [unused-function:unused_helper]")));
  });

  it("`vulture = true` fails --enforce on new findings", async () => {
    const [row] = await checkStandardsSpecific({
      language: "python",
      scan: found,
      enforce: true,
      enabled: { vulture: true },
    });
    assert.equal(row.status, "fail");
  });

  it("only knip and vulture are optional, and `= true` makes them required", () => {
    assert.equal(isOptionalLinter("knip", undefined), true);
    assert.equal(isOptionalLinter("vulture", { vulture: true }), false);
    assert.equal(isOptionalLinter("eslint", undefined), false);
  });
});
