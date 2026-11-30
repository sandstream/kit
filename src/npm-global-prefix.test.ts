import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it } from "node:test";
import { npmGlobalPrefixes } from "./npm-global-prefix.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("resolves home references and preserves escaped comment characters in a prefix", () => {
  const home = mkdtempSync(join(tmpdir(), "kit-npm-config-"));
  try {
    writeFileSync(join(home, ".npmrc"), "prefix=~/packages\\#one ; note\r\n");
    const paths = npmGlobalPrefixes(home, {}, [], () => assert.fail("prefix is readable"));
    assert.deepEqual(paths, [join(home, "packages#one")]);
  } finally {
    rmTemp(home);
  }
});

it("keeps valid paths when a different installation's global config cannot be read", () => {
  const home = mkdtempSync(join(tmpdir(), "kit-npm-config-"));
  try {
    const config = join(home, "one", "etc", "npmrc");
    mkdirSync(dirname(config), { recursive: true });
    writeFileSync(config, "prefix=~/packages");
    mkdirSync(join(home, "two", "etc", "npmrc"), { recursive: true });
    let unreadable = 0;
    const paths = npmGlobalPrefixes(home, {}, [join(home, "one"), join(home, "two")], () => {
      unreadable++;
    });
    assert.deepEqual(paths, [join(home, "packages")]);
    assert.equal(unreadable, 1);
  } finally {
    rmTemp(home);
  }
});

it("refuses to invent a package directory when a configured variable is unavailable", () => {
  const home = mkdtempSync(join(tmpdir(), "kit-npm-config-"));
  try {
    writeFileSync(join(home, ".npmrc"), "prefix=$" + "{KIT_UNAVAILABLE}/packages");
    let unreadable = false;
    const paths = npmGlobalPrefixes(home, {}, [], () => {
      unreadable = true;
    });
    assert.deepEqual(paths, []);
    assert.equal(unreadable, true);
  } finally {
    rmTemp(home);
  }
});
