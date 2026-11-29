import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { appendFileSync, lstatSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { readRegularFileDigest } from "./regular-file-digest.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext, bytes = Buffer.from("abc")) {
  const dir = mkdtempSync(join(tmpdir(), "kit-file-digest-"));
  t.after(() => rmTemp(dir));
  const path = join(dir, "file");
  writeFileSync(path, bytes, { mode: 0o700 });
  return { dir, path, expected: lstatSync(path, { bigint: true }) };
}

it("digests the bytes from the checked file and returns them in bounded chunks", (t) => {
  const bytes = Buffer.alloc(64 * 1024 + 17, 1);
  bytes.fill(2, 64 * 1024);
  const { path, expected } = fixture(t, bytes);
  const chunks: Buffer[] = [];
  const result = readRegularFileDigest(path, expected, bytes.length, (chunk) => {
    assert.ok(chunk.length <= 64 * 1024);
    chunks.push(Buffer.from(chunk));
  });
  assert.deepEqual(Buffer.concat(chunks), bytes);
  assert.deepEqual(result, {
    size: bytes.length,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    executable: (expected.mode & 0o111n) !== 0n,
  });
});

it("rejects non-files and over-limit files with typed errors", (t) => {
  const { dir, path, expected } = fixture(t);
  assert.throws(() => readRegularFileDigest(dir, lstatSync(dir, { bigint: true }), 10), {
    name: "RegularFileDigestError",
    code: "unsupported-file",
  });
  assert.throws(() => readRegularFileDigest(path, expected, 2), {
    name: "RegularFileDigestError",
    code: "input-limit",
  });
});

it("does not read a different file even when its bytes are identical", (t) => {
  const { dir, expected } = fixture(t);
  const other = join(dir, "other");
  writeFileSync(other, "abc", { mode: 0o700 });
  assert.throws(
    () => readRegularFileDigest(other, expected, 3, () => assert.fail("Unexpected file data")),
    { name: "RegularFileDigestError", code: "source-changed" },
  );
});

it("refuses to return a digest for a file that grows during the read", (t) => {
  const { path, expected } = fixture(t);
  assert.throws(
    () => readRegularFileDigest(path, expected, 10, () => appendFileSync(path, "new")),
    { name: "RegularFileDigestError", code: "source-changed" },
  );
});

it("preserves native file errors and callback failures", (t) => {
  const { dir, path, expected } = fixture(t);
  assert.throws(() => readRegularFileDigest(join(dir, "missing"), expected, 3), {
    code: "ENOENT",
  });
  const failure = new Error("consumer failed");
  assert.throws(
    () =>
      readRegularFileDigest(path, expected, 3, () => {
        throw failure;
      }),
    (error) => error === failure,
  );
});
