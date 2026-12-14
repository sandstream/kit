import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { eslintApplies, hasBiome, hasEslintConfig, parseBiomeJson } from "./standards-biome.js";
import { checkStandardsSpecific, scanSpecific } from "./check-standards-specific.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const out = (stdout: string, exitCode = 1): ExecResult => ({
  stdout,
  stderr: "",
  exitCode,
  ok: exitCode === 0,
});

// Shape-only fixture, built from biome's documented `--reporter=json` output (read as data; biome
// is not installed or run here). File names and messages are neutral.
const BIOME_REPORT = JSON.stringify({
  summary: { changed: 0, unchanged: 2, errors: 2, warnings: 1, skipped: 0 },
  diagnostics: [
    {
      category: "lint/suspicious/noDebugger",
      severity: "error",
      description: "This is an unexpected use of the debugger statement.",
      message: [{ elements: [], content: "This is an unexpected use of the debugger statement." }],
      location: {
        path: { file: "src/main.ts" },
        span: [14, 23],
        sourceCode: "const a = 1;\n\ndebugger;\n",
      },
      tags: ["fixable"],
      source: null,
    },
    {
      category: "format",
      severity: "error",
      description: "Formatter would have printed the following content:",
      location: { path: { file: "src/names.ts" }, span: null, sourceCode: null },
    },
    {
      category: "lint/style/useConst",
      severity: "warning",
      description: "This let declares a variable that is only assigned once.",
      location: { path: "src/later.ts", start: { line: 7, column: 3 } },
    },
    {
      category: "lint/nursery/someHint",
      severity: "information",
      description: "Not a finding.",
      location: { path: { file: "src/main.ts" }, span: [0, 1], sourceCode: "x" },
    },
  ],
  command: "check",
});

describe("parseBiomeJson", () => {
  it("reads file, line, category and description of errors and warnings", () => {
    assert.deepEqual(parseBiomeJson(out(BIOME_REPORT)), [
      {
        file: "src/main.ts",
        line: 3,
        rule: "lint/suspicious/noDebugger",
        message: "This is an unexpected use of the debugger statement.",
      },
      {
        file: "src/names.ts",
        line: undefined,
        rule: "format",
        message: "Formatter would have printed the following content:",
      },
      {
        file: "src/later.ts",
        line: 7,
        rule: "lint/style/useConst",
        message: "This let declares a variable that is only assigned once.",
      },
    ]);
  });

  it("skips a notice printed around the report, and gives nothing for output that is not JSON", () => {
    const noisy = `The --reporter=json option is unstable.\n${BIOME_REPORT}\n`;
    assert.equal(parseBiomeJson(out(noisy)).length, 3);
    assert.deepEqual(parseBiomeJson(out("Error: configuration could not be loaded")), []);
  });
});

describe("which of eslint and biome a project configures", () => {
  let root: string;
  const project = (name: string, files: Record<string, string>): string => {
    const dir = join(root, name);
    mkdirSync(dir);
    for (const [file, text] of Object.entries(files)) writeFileSync(join(dir, file), text);
    return dir;
  };
  before(() => {
    root = mkdtempSync(join(tmpdir(), "kit-biome-"));
  });
  after(() => rmSync(root, { recursive: true, force: true }));

  it("biome.json and no eslint config: biome only", () => {
    const dir = project("biome-only", { "biome.json": "{}", "package.json": "{}" });
    assert.equal(hasBiome(dir), true);
    assert.equal(eslintApplies(dir), false);
  });

  it("@biomejs/biome in devDependencies counts as configured", () => {
    const pkg = JSON.stringify({ devDependencies: { "@biomejs/biome": "2.0.0" } });
    const dir = project("biome-dep", { "package.json": pkg });
    assert.equal(hasBiome(dir), true);
    assert.equal(eslintApplies(dir), false);
  });

  it("both configured: both run", () => {
    const dir = project("both", {
      "biome.jsonc": "{}",
      "eslint.config.js": "export default [];\n",
    });
    assert.equal(hasBiome(dir), true);
    assert.equal(eslintApplies(dir), true);
  });

  it("neither configured: eslint keeps its row, biome does not run", () => {
    const dir = project("neither", { "package.json": "{}" });
    assert.equal(hasBiome(dir), false);
    assert.equal(hasEslintConfig(dir), false);
    assert.equal(eslintApplies(dir), true);
  });

  it("`eslintConfig` in package.json is an eslint config", () => {
    const dir = project("pkg-eslint", {
      "package.json": JSON.stringify({ eslintConfig: {} }),
      "biome.json": "{}",
    });
    assert.equal(eslintApplies(dir), true);
  });

  it("scanSpecific runs biome instead of eslint in a biome project", async () => {
    const dir = project("scan-biome", { "biome.json": "{}" });
    const ids = (await scanSpecific(dir, "typescript", { tsc: false, knip: false })).runs.map(
      (r) => r.spec.id,
    );
    assert.deepEqual(ids, ["biome"]);
  });

  it("scanSpecific keeps eslint in a project without biome", async () => {
    const dir = project("scan-plain", { "package.json": "{}" });
    const ids = (await scanSpecific(dir, "typescript", { tsc: false, knip: false })).runs.map(
      (r) => r.spec.id,
    );
    assert.deepEqual(ids, ["eslint"]);
  });
});

describe("biome findings in the specific gate", () => {
  it("are net-new findings like eslint's: warn by default, fail under --enforce", async () => {
    const scan = {
      language: "typescript",
      runs: [
        {
          spec: { id: "biome", label: "biome check" },
          findings: parseBiomeJson(out(BIOME_REPORT)),
          didNotRun: false,
        },
      ],
    };
    const [warn] = await checkStandardsSpecific({ language: "typescript", scan });
    assert.equal(warn.name, "typescript: biome check");
    assert.equal(warn.status, "warn");
    assert.match(warn.detail, /3 new finding\(s\)/);
    assert.ok(
      warn.files?.includes(
        "src/main.ts:3 [lint/suspicious/noDebugger] This is an unexpected use of the debugger statement.",
      ),
    );
    const [fail] = await checkStandardsSpecific({ language: "typescript", scan, enforce: true });
    assert.equal(fail.status, "fail");
  });
});
