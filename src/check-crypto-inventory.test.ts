import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { checkCryptoInventory, inventoryCrypto } from "./check-crypto-inventory.js";
import { ruleForCheck } from "./rules/catalog.js";

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-crypto-inventory-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return {
    root,
    put(path: string, content: string) {
      const target = join(root, ...path.split("/"));
      mkdirSync(join(target, ".."), { recursive: true });
      writeFileSync(target, content);
    },
  };
}

const APP = `const crypto = require("node:crypto");
const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
const h = crypto.createHash("md5").update("x").digest("hex");
const s = crypto.createHash("sha1").update("x").digest("hex");
const c = crypto.createCipheriv("des-ede3-cbc", Buffer.alloc(24), Buffer.alloc(8));
const e = crypto.createECDH("prime256v1");
`;

describe("crypto inventory row", () => {
  it("warns on the note's fixture with file:line for each broken use and counts the rest", async (t) => {
    const f = fixture(t);
    f.put("src/app.js", APP);
    const row = await checkCryptoInventory(f.root);
    assert.equal(row.name, "crypto inventory");
    assert.equal(row.status, "warn");
    assert.equal(row.severity, "medium");
    assert.match(row.detail, /^3 broken: src\/app\.js:2 RSA-1024 \(RSA key under 2048 bits\)/);
    assert.match(row.detail, /src\/app\.js:3 MD5/);
    assert.match(row.detail, /src\/app\.js:5 3DES-CBC/);
    assert.match(
      row.detail,
      /1 quantum-vulnerable \(informational\): ECDH prime256v1 x1; at src\/app\.js:6/,
    );
    assert.match(row.detail, /1 other: SHA-1 x1/);
    assert.deepEqual(row.files, ["src/app.js"]);
    assert.match(row.suggestion ?? "", /kit sbom --cbom/);
    assert.equal(ruleForCheck(row.name)?.id, "CWE-327");
  });

  it("fails instead of warning when KIT_CRYPTO_BROKEN=fail", async (t) => {
    const f = fixture(t);
    f.put("src/app.js", APP);
    const before = process.env.KIT_CRYPTO_BROKEN;
    process.env.KIT_CRYPTO_BROKEN = "fail";
    t.after(() => {
      if (before === undefined) delete process.env.KIT_CRYPTO_BROKEN;
      else process.env.KIT_CRYPTO_BROKEN = before;
    });
    assert.equal((await checkCryptoInventory(f.root)).status, "fail");
  });

  it("passes with the quantum-vulnerable uses listed when nothing is broken", async (t) => {
    const f = fixture(t);
    f.put("src/keys.ts", `generateKeyPairSync("ed25519");\ngenerateKeyPairSync("x25519");\n`);
    f.put("src/hash.ts", `createHash("sha256");\ncreateHash("sha256");\n`);
    const row = await checkCryptoInventory(f.root);
    assert.equal(row.status, "pass");
    assert.match(row.detail, /^4 use\(s\) in 2 file\(s\), none broken; 2 quantum-vulnerable/);
    assert.match(row.detail, /Ed25519 x1, X25519 x1; at src\/keys\.ts:1, src\/keys\.ts:2/);
    assert.match(row.detail, /2 other: SHA-256 x2/);
  });

  it("warns on RSA-2048 under kit's 3072-bit floor, and lists RSA-3072 as information only", async (t) => {
    const f = fixture(t);
    f.put("src/rsa.ts", `generateKeyPairSync("rsa", { modulusLength: 2048 });\n`);
    const floor = await checkCryptoInventory(f.root);
    assert.equal(floor.status, "warn");
    assert.equal(floor.severity, "medium");
    assert.match(
      floor.detail,
      /^1 under kit's 3072-bit floor: src\/rsa\.ts:1 RSA-2048 \(RSA key under kit's 3072-bit floor\)$/,
    );
    assert.deepEqual(floor.files, ["src/rsa.ts"]);
    f.put("src/rsa.ts", `generateKeyPairSync("rsa", { modulusLength: 3072 });\n`);
    const info = await checkCryptoInventory(f.root);
    assert.equal(info.status, "pass");
    assert.match(
      info.detail,
      /1 quantum-vulnerable \(informational\): RSA-3072 x1; at src\/rsa\.ts:1/,
    );
  });

  it("skips a project whose source names no algorithm", async (t) => {
    const f = fixture(t);
    f.put("src/index.ts", "export const x = 1;\n");
    const row = await checkCryptoInventory(f.root);
    assert.equal(row.status, "skip");
    assert.equal(row.detail, "no algorithm named in 1 source file(s)");
  });
});

describe("crypto inventory walk", () => {
  it("skips dependency, build and dot directories and test files", (t) => {
    const f = fixture(t);
    const md5 = `createHash("md5");\n`;
    for (const path of [
      "node_modules/x/index.js",
      "vendor/lib.go",
      "dist/app.js",
      ".venv/lib/a.py",
      "src/app.test.ts",
      "tests/test_crypto.py",
      "pkg/x_test.go",
    ])
      f.put(path, md5);
    f.put("src/real.ts", md5);
    const inv = inventoryCrypto(f.root);
    assert.deepEqual(
      inv.uses.map((u) => u.file),
      ["src/real.ts"],
    );
  });

  it("does not read a file over the size bound and says so", (t) => {
    const f = fixture(t);
    f.put("public/bundle.js", `createHash("md5");${" ".repeat(200)}`);
    const inv = inventoryCrypto(f.root, { maxFiles: 10, maxFileBytes: 100, maxDepth: 5 });
    assert.deepEqual(inv.uses, []);
    assert.deepEqual(inv.oversized, ["public/bundle.js"]);
  });

  it("marks the row incomplete, not passed, when the file limit cuts the walk", async (t) => {
    const f = fixture(t);
    for (const n of [1, 2, 3]) f.put(`src/f${n}.ts`, `createHash("sha256");\n`);
    const inv = inventoryCrypto(f.root, { maxFiles: 2, maxFileBytes: 1000, maxDepth: 5 });
    assert.deepEqual(inv.gaps, ["file limit reached (2)"]);
    const { judgeCryptoInventory } = await import("./check-crypto-inventory.js");
    const row = judgeCryptoInventory(inv);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.match(row.detail, /^incomplete scan: file limit reached/);
  });
});
