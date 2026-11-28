import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, utimesSync, writeFileSync } from "node:fs";
import fs, { type FileReadResult } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkBuiltBundleSecrets } from "./check-client-exposure.js";
import { securityCheckToJson } from "./check-run.js";
import { findAsarSecrets, type ArchiveSecret } from "./scan-build-asar.js";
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

type WindowRead = (
  buffer: Buffer,
  offset: number,
  length: number,
  position: number,
) => Promise<FileReadResult<Buffer>>;

function archiveFixture(t: TestContext, offset = 1): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-asar-coverage-"));
  t.after(() => rmTemp(dir));
  const file = join(dir, "app.asar");
  writeFileSync(
    file,
    Buffer.concat([
      Buffer.alloc(offset - 1, 0x20),
      Buffer.from(`"${KEY}"`),
      Buffer.alloc(256, 0x20),
    ]),
  );
  return file;
}

function interceptArchiveRead(
  t: TestContext,
  path: string,
  intercept: (read: WindowRead) => WindowRead,
): void {
  const originalOpen = fs.open;
  const probe = t.mock.method(fs, "open", async (...args: Parameters<typeof fs.open>) => {
    const handle = await originalOpen(...args);
    if (args[0] === path) t.mock.method(handle, "read", intercept(handle.read.bind(handle)));
    return handle;
  });
  syncBuiltinESMExports();
  t.after(() => {
    probe.mock.restore();
    syncBuiltinESMExports();
  });
}

async function assertIncompleteScan(file: string, expected: RegExp): Promise<void> {
  await assert.rejects(findAsarSecrets(file, "app.asar", { window: 64, overlap: 48 }), (error) => {
    assert.ok(error instanceof Error);
    assert.equal(error.name, "AsarScanIncompleteError");
    assert.match(error.message, expected);
    assert.ok("findings" in error && Array.isArray(error.findings));
    assert.deepEqual(
      error.findings.map(({ evidence }: ArchiveSecret) => evidence),
      [{ file: "app.asar", byteOffset: 1, pattern: "stripe-key" }],
    );
    return true;
  });
}

describe("ASAR read coverage", () => {
  it("fills short reads before advancing the overlapping window", async (t) => {
    const file = archiveFixture(t, 55);
    interceptArchiveRead(
      t,
      file,
      (read) => (buffer, offset, length, position) =>
        read(buffer, offset, Math.min(length, 11), position),
    );
    const findings = await findAsarSecrets(file, "app.asar", { window: 64, overlap: 48 });
    assert.ok(Array.isArray(findings));
    assert.deepEqual(
      findings.map(({ evidence }) => evidence),
      [{ file: "app.asar", byteOffset: 55, pattern: "stripe-key" }],
    );
  });

  for (const mode of ["EOF", "read error"] as const) {
    it(`retains an observed match after premature ${mode}`, async (t) => {
      const file = archiveFixture(t);
      interceptArchiveRead(t, file, (read) => async (buffer, offset, length, position) => {
        if (position === 0) return read(buffer, offset, length, position);
        if (mode === "EOF") return { bytesRead: 0, buffer };
        throw new Error("fixture read failed");
      });
      await assertIncompleteScan(file, /ended early|could not be read/i);
    });
  }

  it("refuses a directory in place of a regular archive", async (t) => {
    const directory = mkdtempSync(join(tmpdir(), "kit-asar-directory-"));
    t.after(() => rmTemp(directory));
    await assert.rejects(findAsarSecrets(directory, "app.asar"), {
      name: "AsarScanIncompleteError",
      message: /not a regular file/,
    });
  });

  it("retains a match and marks a same-size in-place change incomplete", async (t) => {
    const file = archiveFixture(t);
    interceptArchiveRead(t, file, (read) => async (buffer, offset, length, position) => {
      const result = await read(buffer, offset, length, position);
      if (position === 0) {
        writeFileSync(file, "!", { flag: "r+" });
        const earlier = new Date(2000, 0, 1);
        utimesSync(file, earlier, earlier);
      }
      return result;
    });
    await assertIncompleteScan(file, /changed/i);
  });

  it("retains a match when the path no longer names the opened file", async (t) => {
    const file = archiveFixture(t);
    const replacement = archiveFixture(t);
    let startedReading = false;
    interceptArchiveRead(t, file, (read) => (...args) => {
      startedReading = true;
      return read(...args);
    });
    const originalLstat = fs.lstat;
    const probe = t.mock.method(fs, "lstat", (...args: Parameters<typeof fs.lstat>) => {
      if (startedReading && args[0] === file) return originalLstat(replacement, { bigint: true });
      return originalLstat(...args);
    });
    syncBuiltinESMExports();
    t.after(() => {
      probe.mock.restore();
      syncBuiltinESMExports();
    });
    await assertIncompleteScan(file, /changed/i);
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
