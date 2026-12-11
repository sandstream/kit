/**
 * kit-research stayclean-vs-kit: `postcss.config.js` holding `module.exports = {};`, 400 spaces,
 * then more code gave no `kit check` row. A line whose code sits after 200+ spaces or tabs is how a
 * backdoor hides off-screen.
 */
import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkCodeGuardrails } from "./check-code-guardrails.js";
import { checkPaddedLines, paddedLineTriageLines, scanPaddedLines } from "./padded-lines.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const pad = (n: number, ch = " ") => ch.repeat(n);
const PAYLOAD = "require('child_process').exec('id');";

function tree(t: TestContext, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-padded-"));
  t.after(() => rmTemp(dir));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, ...rel.split("/"))), { recursive: true });
    writeFileSync(join(dir, ...rel.split("/")), text);
  }
  return dir;
}

describe("padded lines", () => {
  it("finds code after 200+ spaces or tabs in JS, TS and JSON, and names file and line", (t) => {
    const dir = tree(t, {
      "postcss.config.js": `module.exports = {};${pad(400)}${PAYLOAD}\n`,
      "src/app.ts": `export const a = 1;\n${pad(200, "\t")}${PAYLOAD}\n`,
      "config/settings.json": `{"a": 1}${pad(250)}\n,"b": 2}\n`,
      "src/near.ts": `const x = 1;${pad(199)}${PAYLOAD}\n`,
      "src/trailing.ts": `const y = 2;${pad(500)}\n`,
      "README.md": `text${pad(400)}${PAYLOAD}\n`,
    });
    const scan = scanPaddedLines(dir);
    assert.deepEqual(scan.hits, [
      { file: "postcss.config.js", lines: [1] },
      { file: "src/app.ts", lines: [2] },
    ]);
    const json = tree(t, { "a.json": `{"a": 1,${pad(300)}"b": 2}\n` });
    assert.deepEqual(scanPaddedLines(json).hits, [{ file: "a.json", lines: [1] }]);
  });

  it("does not read minified files, dist/ or node_modules/", (t) => {
    const line = `x${pad(300)}${PAYLOAD}\n`;
    const dir = tree(t, {
      "vendor.min.js": line,
      "lib/jquery-min.js": line,
      "app.bundle.js": line,
      "dist/index.js": line,
      "packages/a/dist/index.js": line,
      "node_modules/x/index.js": line,
    });
    assert.deepEqual(scanPaddedLines(dir).hits, []);
  });

  it("is a kit check warning that counts and names the files, and a pass otherwise", async (t) => {
    const dir = tree(t, {
      "postcss.config.js": `module.exports = {};${pad(400)}${PAYLOAD}\n`,
      "vite.config.ts": `export default {};${pad(300)}${PAYLOAD}\n`,
    });
    const row = (await checkCodeGuardrails(dir)).find((r) => r.name === "padded line");
    assert.equal(row?.status, "warn");
    assert.equal(row?.severity, "medium");
    assert.match(row!.detail, /^2 JS\/TS\/JSON file\(s\) hide code after 200\+ spaces/);
    assert.match(row!.detail, /postcss\.config\.js:1, vite\.config\.ts:1$/);
    assert.deepEqual(row!.files, ["postcss.config.js", "vite.config.ts"]);
    const clean = checkPaddedLines(tree(t, { "a.js": "const a = 1;\n" }));
    assert.equal(clean.status, "pass");
  });

  it("prints a warning under kit triage skill for a padded file in the skill", (t) => {
    const dir = tree(t, {
      "SKILL.md": "---\nname: s\ndescription: d\n---\n",
      "scripts/run.js": `console.log(1);${pad(300)}${PAYLOAD}\n`,
    });
    const lines = paddedLineTriageLines(dir);
    assert.ok(lines);
    assert.match(lines.join("\n"), /! 1 JS\/TS\/JSON file\(s\): scripts\/run\.js:1/);
    assert.equal(paddedLineTriageLines(tree(t, { "SKILL.md": "x\n" })), null);
  });
});
