import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, utimesSync, writeFileSync } from "node:fs";
import fs, { type FileReadResult } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { BuildScanIncompleteError, scanBuildArtifacts, type BuildHit } from "./scan-build.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const placeholder = "sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123";
const prefix = '// Ordinary build artifact.\nconst key="' + placeholder + '";\n';
const script = prefix + "export const value = 1;\n";
const expectedScript = { file: "dist/bundle.js", line: 2, pattern: "stripe-key" };

type ChunkRead = (
  buffer: Buffer,
  offset: number,
  length: number,
  position: number,
) => Promise<FileReadResult<Buffer>>;

function textArtifact(t: TestContext, content = script, name = "bundle.js") {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-build-text-read-")));
  t.after(() => rmTemp(dir));
  const dist = join(dir, "dist");
  mkdirSync(dist);
  const path = join(dist, name);
  writeFileSync(path, content);
  return { dir, path };
}

function interceptRead(t: TestContext, path: string, intercept: (read: ChunkRead) => ChunkRead) {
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

function secretEvidence(hits: BuildHit[]) {
  return hits.flatMap(({ findings }) =>
    findings.filter(({ label }) => label === "stripe-key").map(({ evidence }) => evidence),
  );
}

async function assertIncompleteHit(
  dir: string,
  reason: RegExp,
  expected = expectedScript,
): Promise<void> {
  await assert.rejects(scanBuildArtifacts(dir), (error: unknown) => {
    assert.ok(error instanceof BuildScanIncompleteError);
    assert.ok(
      error.issues.some(({ file, detail }) => file === expected.file && reason.test(detail)),
    );
    assert.deepEqual(secretEvidence(error.hits), [expected]);
    return true;
  });
}

function stopAfter(bytes: number, mode: "EOF" | "read error") {
  return (read: ChunkRead): ChunkRead =>
    async (buffer, offset, length, position) => {
      const available = bytes - position;
      if (available > 0) return read(buffer, offset, Math.min(length, available), position);
      if (mode === "EOF") return { bytesRead: 0, buffer };
      throw new Error("fixture read failed");
    };
}

it("scans the complete build script when the file handle returns 16 bytes at a time", async (t) => {
  const { dir, path } = textArtifact(t);
  interceptRead(
    t,
    path,
    (read) => (buffer, offset, length, position) =>
      read(buffer, offset, Math.min(length, 16), position),
  );
  assert.deepEqual(secretEvidence(await scanBuildArtifacts(dir)), [expectedScript]);
});

for (const mode of ["EOF", "read error"] as const) {
  it("retains a script finding observed before premature " + mode, async (t) => {
    const { dir, path } = textArtifact(t);
    interceptRead(t, path, stopAfter(Buffer.byteLength(prefix), mode));
    const reason = mode === "EOF" ? /ended early/i : /could not be read completely/i;
    await assertIncompleteHit(dir, reason);
  });
}

it("retains the physical source-map line before an incomplete read", async (t) => {
  const mapPrefix = [
    "{",
    '  "version": 3,',
    '  "sourcesContent": [',
    "    " + JSON.stringify(placeholder),
    "  ]",
    "}",
    "",
  ].join("\n");
  const { dir, path } = textArtifact(t, mapPrefix + " \n", "bundle.js.map");
  interceptRead(t, path, stopAfter(Buffer.byteLength(mapPrefix), "EOF"));
  await assertIncompleteHit(dir, /ended early/i, {
    file: "dist/bundle.js.map",
    line: 4,
    pattern: "stripe-key",
  });
});

it("reports a same-size change while retaining the observed script finding", async (t) => {
  const { dir, path } = textArtifact(t);
  interceptRead(t, path, (read) => async (buffer, offset, length, position) => {
    const result = await read(buffer, offset, length, position);
    if (position === 0) {
      writeFileSync(path, "!", { flag: "r+" });
      const earlier = new Date(2000, 0, 1);
      utimesSync(path, earlier, earlier);
    }
    return result;
  });
  await assertIncompleteHit(dir, /changed/i);
});

it("reports replacement of an open script path without discarding the finding", async (t) => {
  const { dir, path } = textArtifact(t);
  const replacement = join(dir, "replacement.js");
  writeFileSync(replacement, script);
  let readStarted = false;
  interceptRead(t, path, (read) => (...args) => {
    readStarted = true;
    return read(...args);
  });
  const originalLstat = fs.lstat;
  const probe = t.mock.method(fs, "lstat", (...args: Parameters<typeof fs.lstat>) => {
    if (readStarted && args[0] === path) return originalLstat(replacement, { bigint: true });
    return originalLstat(...args);
  });
  syncBuiltinESMExports();
  t.after(() => {
    probe.mock.restore();
    syncBuiltinESMExports();
  });
  await assertIncompleteHit(dir, /changed/i);
});
