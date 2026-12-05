/**
 * kit-research gate battery, row S06-base64 (re-run 2026-12-04): a Stripe-shaped key written as
 * `atob("<base64>")` in `dist/main.js` passed `kit security scan-build` with exit 0. All keys below
 * are synthetic and assembled at run time.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { base64DecoderLiterals } from "./scan-build-base64.js";
import { scanBuildArtifacts } from "./scan-build.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const KEY = ["sk", "live", "4eC39HqLyjWDarjtT1zdp7dc"].join("_");
const B64 = Buffer.from(KEY).toString("base64");

async function scanDist(body: string) {
  const dir = mkdtempSync(join(tmpdir(), "kit-scan-build-b64-"));
  try {
    mkdirSync(join(dir, "dist"));
    writeFileSync(join(dir, "dist", "main.js"), body);
    return await scanBuildArtifacts(dir);
  } finally {
    rmTemp(dir);
  }
}

describe("scan-build reads base64 literals passed to a decoder", () => {
  it("finds a key behind atob() and Buffer.from(…, 'base64'), on the literal's line", async () => {
    for (const call of [`atob("${B64}")`, `Buffer.from('${B64}', "base64")`]) {
      const hits = await scanDist(`console.log(1);\nconst k=${call};\n`);
      const finding = hits[0]?.findings.find((f) => f.label === "stripe-key");
      assert.ok(finding, call);
      assert.deepEqual(finding.evidence, { file: "dist/main.js", line: 2, pattern: "stripe-key" });
      assert.ok(!JSON.stringify(hits).includes(KEY), "the decoded key is not echoed");
    }
  });

  it("leaves base64 that is not a decoder argument, or decodes to no key, alone", async () => {
    const font = Buffer.from("x".repeat(64)).toString("base64");
    const body = `const a="${B64}";\nconst f=atob("${font}");\nconst u=Buffer.from("${B64}");\n`;
    assert.deepEqual(await scanDist(body), []);
  });

  it("decodes standard and URL-safe alphabets, and skips short or oversized literals", () => {
    const urlSafe = B64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const found = base64DecoderLiterals(`atob("${urlSafe}") b64decode(b"${B64}") atob("QUJD")`);
    assert.deepEqual(
      found.map((l) => l.decoded),
      [KEY, KEY],
    );
    assert.deepEqual(base64DecoderLiterals(`atob("${"A".repeat(70_000)}")`), []);
  });
});
