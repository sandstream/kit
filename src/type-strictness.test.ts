import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";

import {
  checkTypeStrictness,
  extendsPath,
  iniSection,
  mypyStrictness,
  pyrightStrictness,
  tsStrictness,
  type ReadRepoFile,
} from "./type-strictness.js";

const files =
  (map: Record<string, string>): ReadRepoFile =>
  (rel) =>
    map[rel];

describe("tsStrictness", () => {
  it("strict: true passes", () => {
    const r = tsStrictness(files({ "tsconfig.json": '{ "compilerOptions": { "strict": true } }' }));
    assert.equal(r?.strict, true);
    assert.deepEqual(r?.gaps, []);
  });

  it("strict: false names strict and both flags, JSONC comments and trailing commas allowed", () => {
    const text = `{
      // project settings
      "compilerOptions": { "strict": false, /* loose */ "target": "ES2022", },
    }`;
    const r = tsStrictness(files({ "tsconfig.json": text }));
    assert.equal(r?.strict, false);
    assert.deepEqual(r?.gaps, [
      { setting: "strict", value: "false" },
      { setting: "noImplicitAny", value: "unset" },
      { setting: "strictNullChecks", value: "unset" },
    ]);
  });

  it("strict off with both flags on is strict enough", () => {
    const text = '{ "compilerOptions": { "noImplicitAny": true, "strictNullChecks": true } }';
    assert.equal(tsStrictness(files({ "tsconfig.json": text }))?.strict, true);
  });

  it("an explicit flag overrides strict: true", () => {
    const text = '{ "compilerOptions": { "strict": true, "strictNullChecks": false } }';
    const r = tsStrictness(files({ "tsconfig.json": text }));
    assert.equal(r?.strict, false);
    assert.deepEqual(r?.gaps, [{ setting: "strictNullChecks", value: "false" }]);
  });

  it("follows extends inside the repository, child over parent", () => {
    const read = files({
      "tsconfig.json": '{ "extends": "./config/base.json", "compilerOptions": {} }',
      "config/base.json": '{ "extends": "./root.json" }',
      "config/root.json": '{ "compilerOptions": { "strict": true } }',
    });
    assert.equal(tsStrictness(read)?.strict, true);
    const off = files({
      "tsconfig.json": '{ "extends": ["./base.json"], "compilerOptions": { "strict": false } }',
      "base.json": '{ "compilerOptions": { "strict": true } }',
    });
    assert.equal(tsStrictness(off)?.strict, false);
  });

  it("an extends it cannot read leaves the verdict unknown, not a warning", () => {
    const read = files({ "tsconfig.json": '{ "extends": "@scope/strictest" }' });
    const r = tsStrictness(read);
    assert.equal(r?.strict, false);
    assert.match(r?.unknown ?? "", /@scope\/strictest/);
  });

  it("no tsconfig.json → null", () => {
    assert.equal(tsStrictness(files({})), null);
  });

  it("extendsPath stays inside the repository", () => {
    assert.equal(extendsPath("a/tsconfig.json", "../base.json"), "base.json");
    assert.equal(extendsPath("tsconfig.json", "../outside.json"), null);
    assert.equal(extendsPath("tsconfig.json", "/etc/base.json"), null);
    assert.equal(extendsPath("tsconfig.json", "pkg/tsconfig"), "node_modules/pkg/tsconfig.json");
  });
});

describe("mypyStrictness / pyrightStrictness", () => {
  it("pyproject [tool.mypy] strict = false is not strict", () => {
    const r = mypyStrictness(files({ "pyproject.toml": "[tool.mypy]\nstrict = false\n" }));
    assert.equal(r?.file, "pyproject.toml");
    assert.equal(r?.strict, false);
    assert.deepEqual(r?.gaps[0], { setting: "strict", value: "false" });
  });

  it("strict = true, or disallow_untyped_defs, passes", () => {
    assert.equal(
      mypyStrictness(files({ "pyproject.toml": "[tool.mypy]\nstrict = true\n" }))?.strict,
      true,
    );
    const ini = "[mypy]\ndisallow_untyped_defs = True\n";
    assert.equal(mypyStrictness(files({ "mypy.ini": ini }))?.strict, true);
  });

  it("mypy.ini wins over pyproject.toml, as in mypy", () => {
    const r = mypyStrictness(
      files({
        "mypy.ini": "[mypy]\nstrict = False\n",
        "pyproject.toml": "[tool.mypy]\nstrict = true\n",
      }),
    );
    assert.equal(r?.file, "mypy.ini");
    assert.equal(r?.strict, false);
  });

  it("setup.cfg [mypy] is read; [mypy-*] sections are not the global one", () => {
    const cfg = "[mypy-vendor.*]\nstrict = True\n[mypy]\nwarn_unused_ignores = True\n";
    const r = mypyStrictness(files({ "setup.cfg": cfg }));
    assert.equal(r?.file, "setup.cfg");
    assert.equal(r?.strict, false);
    assert.equal(mypyStrictness(files({ "setup.cfg": "[metadata]\nname = x\n" })), null);
  });

  it("pyright typeCheckingMode", () => {
    const json = '{ // c\n "typeCheckingMode": "basic" }';
    assert.deepEqual(pyrightStrictness(files({ "pyrightconfig.json": json }))?.gaps, [
      { setting: "typeCheckingMode", value: "basic" },
    ]);
    const toml = '[tool.pyright]\ntypeCheckingMode = "strict"\n';
    assert.equal(pyrightStrictness(files({ "pyproject.toml": toml }))?.strict, true);
  });

  it("iniSection reads keys case-insensitively", () => {
    assert.deepEqual(iniSection("[mypy]\nStrict = 1\n; c\n", "mypy"), { strict: "1" });
  });
});

describe("checkTypeStrictness", () => {
  it("returns null for a language it does not read, or with no such project", () => {
    assert.equal(checkTypeStrictness(process.cwd(), "go"), null);
    assert.equal(checkTypeStrictness(join(process.cwd(), "docs"), "typescript"), null);
    assert.equal(checkTypeStrictness(join(process.cwd(), "docs"), "python"), null);
  });

  it("kit's own tsconfig.json is strict", () => {
    const row = checkTypeStrictness(process.cwd(), "typescript");
    assert.equal(row?.status, "pass", row?.detail);
  });
});
