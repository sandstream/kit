import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkBuiltBundleSecrets } from "./check-client-exposure.js";
import { securityCheckToJson } from "./check-run.js";
import { findAsarSecrets } from "./scan-build-asar.js";
import { scanBuildArtifacts, type BuildScanReport } from "./scan-build.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// Split so the fixture is not itself a key in the source tree.
const KEY = "sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123";

/** An asar-shaped file: a binary size prefix, a JSON header, then a packed file holding `body`. */
function asar(body: string): Buffer {
  const header = JSON.stringify({ files: { "main.js": { size: body.length, offset: "0" } } });
  return Buffer.concat([
    Buffer.from([4, 0, 0, 0, 0, 0, 0, 0]),
    Buffer.from(header),
    Buffer.from(body),
  ]);
}

it("distinguishes archive byte positions from physical lines in mixed build findings", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kit-asar-check-"));
  t.after(() => rmTemp(dir));
  const archiveFile = "dist/app.asar";
  const textFile = "dist/assets/main.js";
  const archive = asar(`const k="${KEY}";`);
  mkdirSync(join(dir, "dist", "assets"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ devDependencies: { vite: "^5" } }));
  writeFileSync(join(dir, archiveFile), archive);
  writeFileSync(join(dir, textFile), `// Intro.\nconst k="${KEY}";\n`);

  const json = securityCheckToJson(await checkBuiltBundleSecrets(dir));
  assert.equal(json.status, "fail");
  assert.equal(json.scanIncomplete, undefined);
  assert.equal(json.findingSources?.length, 2);
  const [byte, line] = [
    json.findingSources?.find(({ evidence }) => evidence.status === "missing"),
    json.findingSources?.find(({ evidence }) => evidence.status === "located"),
  ];
  assert.deepEqual(byte, {
    severity: "critical",
    evidence: { status: "missing", reported: [{ file: archiveFile, pattern: "stripe-key" }] },
    archiveEvidence: { file: archiveFile, byteOffset: archive.indexOf(KEY), pattern: "stripe-key" },
  });
  assert.deepEqual(line, {
    severity: "critical",
    evidence: {
      status: "located",
      locations: [{ file: textFile, line: 2, pattern: "stripe-key" }],
    },
  });
  assert.doesNotMatch(JSON.stringify(json), /sk_live|WxYz123|preview/);
});

describe("findAsarSecrets", () => {
  it("finds a key packed inside an asar", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-asar-"));
    t.after(() => rmTemp(dir));
    const file = join(dir, "app.asar");
    writeFileSync(file, asar(`const k="${KEY}";`));
    const found = await findAsarSecrets(file, "app.asar");
    assert.ok(Array.isArray(found) && found.some((f) => f.label === "stripe-key"));
  });

  it("finds a key that straddles a window boundary, and reports it once", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-asar-"));
    t.after(() => rmTemp(dir));
    const file = join(dir, "app.asar");
    // Window 64 bytes, overlap 48: the key starts 10 bytes before the first window's end.
    writeFileSync(
      file,
      Buffer.concat([Buffer.alloc(54, 0x20), Buffer.from(`"${KEY}"`), Buffer.alloc(200, 0x20)]),
    );
    const found = await findAsarSecrets(file, "app.asar", { window: 64, overlap: 48 });
    assert.ok(Array.isArray(found));
    assert.deepEqual(
      found.filter((f) => f.label === "stripe-key").map((f) => f.evidence),
      [{ file: "app.asar", byteOffset: 55, pattern: "stripe-key" }],
    );
  });
});

it("keeps distinct archive byte offsets even when both matches are redacted identically", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kit-asar-offsets-"));
  t.after(() => rmTemp(dir));
  const file = join(dir, "app.asar");
  const first = ["A0b1C2d3", "E4f5G6h7", "I8j9K0l1", "M2n3O4p5"].join("");
  const second = [...first].reverse().join("");
  const archive = asar(`const a={api_key:"${first}"};const b={api_key:"${second}"};`);
  writeFileSync(file, archive);
  const offsets = [archive.indexOf("api_key"), archive.lastIndexOf("api_key")];

  const findings = await findAsarSecrets(file, "app.asar");
  assert.ok(Array.isArray(findings));
  assert.deepEqual(
    findings.filter(({ label }) => label === "keyed-secret").map(({ evidence }) => evidence),
    offsets.map((byteOffset) => ({ file: "app.asar", byteOffset, pattern: "keyed-secret" })),
  );
});

describe("scanBuildArtifacts and Electron output", () => {
  it("flags a key in an electron-builder app.asar, which used to pass", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-asar-"));
    t.after(() => rmTemp(dir));
    const resources = join(dir, "dist", "linux-unpacked", "resources");
    mkdirSync(resources, { recursive: true });
    writeFileSync(join(resources, "app.asar"), asar(`const k="${KEY}";`));
    const hits = await scanBuildArtifacts(dir);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].file, "dist/linux-unpacked/resources/app.asar");
  });

  it("counts the files it did not read, by type", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-asar-"));
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist", "main.js"), "ok\n");
    writeFileSync(join(dir, "dist", "x.AppImage"), "binary");
    writeFileSync(join(dir, "dist", "a.node"), "binary");
    writeFileSync(join(dir, "dist", "b.node"), "binary");
    writeFileSync(join(dir, "dist", "LICENSE"), "text");
    const report: BuildScanReport = { skipped: {} };
    await scanBuildArtifacts(dir, undefined, report);
    assert.deepEqual(report.skipped, { ".AppImage": 1, ".node": 2, "(no extension)": 1 });
  });
});
