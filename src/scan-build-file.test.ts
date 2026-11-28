import assert from "node:assert/strict";
import { mkdtempSync, utimesSync, writeFileSync } from "node:fs";
import fs, { type FileHandle } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { openBuildFile, readBuildSpan } from "./scan-build-file.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), "kit-build-file-"));
  t.after(() => rmTemp(root));
  const path = join(root, "artifact");
  writeFileSync(path, "0123456789");
  return path;
}

it("fills a bounded positional span across short reads", async (t) => {
  const path = fixture(t);
  const { handle, size, verify } = await openBuildFile(path);
  try {
    assert.equal(size, 10n);
    const read = handle.read.bind(handle);
    const requests: number[][] = [];
    t.mock.method(handle, "read", (buffer: Buffer, offset: number, length: number, pos: number) => {
      requests.push([offset, length, pos]);
      return read(buffer, offset, Math.min(length, 2), pos);
    });
    const buffer = Buffer.alloc(5);
    assert.deepEqual(await readBuildSpan(handle, buffer, 2), { count: 5 });
    assert.equal(buffer.toString(), "23456");
    assert.deepEqual(requests, [
      [0, 5, 2],
      [2, 3, 4],
      [4, 1, 6],
    ]);
    await verify();
  } finally {
    await handle.close();
  }
});

for (const problem of ["eof", "read-error"] as const) {
  it(`keeps the readable prefix on ${problem}`, async (t) => {
    const path = fixture(t);
    const { handle } = await openBuildFile(path);
    try {
      if (problem === "read-error") {
        const read = handle.read.bind(handle);
        t.mock.method(
          handle,
          "read",
          async (buffer: Buffer, offset: number, length: number, pos: number) => {
            if (pos === 10) throw new Error("fixture read failed");
            return read(buffer, offset, length, pos);
          },
        );
      }
      const buffer = Buffer.alloc(5);
      assert.deepEqual(await readBuildSpan(handle, buffer, 7), { count: 3, problem });
      assert.equal(buffer.subarray(0, 3).toString(), "789");
    } finally {
      await handle.close();
    }
  });
}

it("rejects a same-size change during verification", async (t) => {
  const path = fixture(t);
  const { handle, verify } = await openBuildFile(path);
  try {
    const earlier = new Date(2000, 0, 1);
    utimesSync(path, earlier, earlier);
    await assert.rejects(verify(), { name: "BuildFileError", code: "changed" });
  } finally {
    await handle.close();
  }
});

it("checks the path after opening and closes the descriptor when validation fails", async (t) => {
  const path = fixture(t);
  const replacement = fixture(t);
  const opened: FileHandle[] = [];
  const actualOpen = fs.open;
  const actualLstat = fs.lstat;
  const open = t.mock.method(fs, "open", async (...args: Parameters<typeof fs.open>) => {
    const handle = await actualOpen(...args);
    if (args[0] === path) opened.push(handle);
    return handle;
  });
  const lstat = t.mock.method(fs, "lstat", (...args: Parameters<typeof fs.lstat>) => {
    if (opened.length && args[0] === path) return actualLstat(replacement, { bigint: true });
    return actualLstat(...args);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(openBuildFile(path), { name: "BuildFileError", code: "changed" });
    assert.equal(opened.length, 1);
    assert.equal(opened[0].fd, -1);
  } finally {
    open.mock.restore();
    lstat.mock.restore();
    syncBuiltinESMExports();
    for (const handle of opened) await handle.close();
  }
});
