import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkFsWriteRealpath } from "./realpath-check.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

describe("checkFsWriteRealpath", () => {
  it("allows writes inside an existing or not-yet-created scope root", () => {
    const proj = mkdtempSync(join(tmpdir(), "kit-rp-"));
    try {
      const srcRoot = join(proj, "src");
      assert.equal(checkFsWriteRealpath(join(srcRoot, "new.ts"), srcRoot).ok, true);
      mkdirSync(srcRoot, { recursive: true });
      assert.equal(checkFsWriteRealpath(join(srcRoot, "nested", "a.ts"), srcRoot).ok, true);
    } finally {
      rmTemp(proj);
    }
  });

  it("denies writes through a symlink escaping the root", () => {
    const proj = mkdtempSync(join(tmpdir(), "kit-rp-esc-"));
    try {
      const srcRoot = join(proj, "src");
      mkdirSync(srcRoot, { recursive: true });
      symlinkSync(
        tmpdir(),
        join(srcRoot, "out"),
        process.platform === "win32" ? "junction" : undefined,
      );
      const res = checkFsWriteRealpath(join(srcRoot, "out", "evil.ts"), srcRoot);
      assert.equal(res.ok, false);
    } finally {
      rmTemp(proj);
    }
  });

  it("fails closed on a dangling symlink pointing outside the root", (t) => {
    if (process.platform === "win32") {
      t.skip("POSIX dangling symlink test; Windows requires Developer Mode for file symlinks");
      return;
    }
    const proj = mkdtempSync(join(tmpdir(), "kit-rp-dangle-"));
    try {
      const srcRoot = join(proj, "src");
      mkdirSync(srcRoot, { recursive: true });
      symlinkSync(join(tmpdir(), "nonexistent-outside-target"), join(srcRoot, "dangle"));
      const res = checkFsWriteRealpath(join(srcRoot, "dangle", "evil.ts"), srcRoot);
      assert.equal(res.ok, false);
    } finally {
      rmTemp(proj);
    }
  });
});
