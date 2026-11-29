import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { parseManifest, verifyThreatData, type ThreatManifest } from "./threat-data.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

/** Build a signed bundle in a tmp dir; returns {dir, pub}. */
function makeBundle(artifacts: { path: string; bytes: string; env?: string }[]) {
  const dir = mkdtempSync(join(tmpdir(), "kit-td-"));
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  for (const a of artifacts) {
    const path = join(dir, a.path);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, a.bytes);
  }
  const manifest: ThreatManifest = {
    version: 1,
    created: new Date().toISOString(),
    artifacts: artifacts.map((a) => ({
      path: a.path,
      sha256: createHash("sha256").update(a.bytes).digest("hex"),
      env: a.env,
    })),
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2));
  writeFileSync(join(dir, "manifest.json"), manifestBytes);
  const sig = cryptoSign(null, manifestBytes, privateKey).toString("base64");
  writeFileSync(join(dir, "manifest.json.sig"), sig);
  return { dir, pub: publicKey.export({ type: "spki", format: "pem" }) as string };
}

describe("parseManifest", () => {
  it("rejects bad json, missing fields, bad sha, path escape", () => {
    assert.throws(() => parseManifest("{nope"), /not valid JSON/);
    assert.throws(() => parseManifest(JSON.stringify({ artifacts: [] })), /version/);
    assert.throws(
      () => parseManifest(JSON.stringify({ version: 1, artifacts: [{ path: "a", sha256: "xx" }] })),
      /sha256/,
    );
    assert.throws(
      () =>
        parseManifest(
          JSON.stringify({
            version: 1,
            artifacts: [{ path: "../escape", sha256: "a".repeat(64) }],
          }),
        ),
      /escapes the bundle/,
    );
  });
});

describe("verifyThreatData", () => {
  it("verifies a correctly signed bundle and returns the env wiring", () => {
    const { dir, pub } = makeBundle([
      { path: "cache/grype.db", bytes: "fake-grype-db", env: "GRYPE_DB_CACHE_DIR" },
      { path: "osv.db", bytes: "fake-osv-db" },
    ]);
    try {
      const r = verifyThreatData(dir, pub);
      assert.ok(r.ok);
      assert.equal(r.ok && r.artifacts, 2);
      assert.equal(r.ok && r.env.GRYPE_DB_CACHE_DIR, realpathSync(join(dir, "cache", "grype.db")));
      assert.ok(r.ok && !("OSV" in r.env)); // no env declared for osv.db
    } finally {
      rmTemp(dir);
    }
  });

  it("FAILS CLOSED on a tampered artifact", () => {
    const { dir, pub } = makeBundle([{ path: "grype.db", bytes: "fake-grype-db" }]);
    try {
      writeFileSync(join(dir, "grype.db"), "tampered!"); // change bytes after signing
      const r = verifyThreatData(dir, pub);
      assert.equal(r.ok, false);
      assert.match(r.ok === false ? r.reason : "", /tampered|mismatch/);
    } finally {
      rmTemp(dir);
    }
  });

  it("FAILS CLOSED on a bad signature / wrong key", () => {
    const { dir } = makeBundle([{ path: "a.db", bytes: "x" }]);
    const other = generateKeyPairSync("ed25519").publicKey.export({
      type: "spki",
      format: "pem",
    }) as string;
    try {
      const r = verifyThreatData(dir, other); // verify with the WRONG key
      assert.equal(r.ok, false);
      assert.match(r.ok === false ? r.reason : "", /signature/);
    } finally {
      rmTemp(dir);
    }
  });

  it("FAILS CLOSED on a missing artifact", () => {
    const { dir, pub } = makeBundle([{ path: "a.db", bytes: "x" }]);
    try {
      rmSync(join(dir, "a.db"));
      const r = verifyThreatData(dir, pub);
      assert.ok(!r.ok);
      assert.equal(r.status, "missing");
      assert.match(r.reason, /artifact a\.db not found/);
    } finally {
      rmTemp(dir);
    }
  });

  it("FAILS CLOSED when the manifest or signature file is absent", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-td-empty-"));
    try {
      const r = verifyThreatData(dir, "-----BEGIN PUBLIC KEY-----\ninvalid\n");
      assert.equal(r.ok, false);
      assert.match(r.ok === false ? r.reason : "", /manifest\.json not found/);
    } finally {
      rmTemp(dir);
    }
  });
});

it("reports oversized key and signature data before parsing", (t) => {
  const { dir, pub } = makeBundle([{ path: "db", bytes: "fixture" }]);
  t.after(() => rmTemp(dir));
  const key = join(dir, "key.pem");
  const paddedKey = pub + " ".repeat(64 * 1024);
  writeFileSync(key, paddedKey);
  for (const ref of [key, paddedKey]) {
    const result = verifyThreatData(dir, ref);
    assert.ok(!result.ok);
    assert.equal(result.status, "unsupported");
    assert.match(result.reason, /public key/);
  }
  appendFileSync(join(dir, "manifest.json.sig"), " ".repeat(1024));
  const result = verifyThreatData(dir, pub);
  assert.ok(!result.ok);
  assert.equal(result.status, "unsupported");
  assert.match(result.reason, /manifest\.json\.sig/);
});

it(
  "accepts a link to the configured trusted key and refuses a linked artifact",
  {
    skip: process.platform === "win32" ? "file symlinks can require privileges on Windows" : false,
  },
  (t) => {
    const { dir, pub } = makeBundle([{ path: "db", bytes: "fixture", env: "KIT_TEST_DB" }]);
    t.after(() => rmTemp(dir));
    const key = join(dir, "key.pem");
    const keyLink = join(dir, "key-link.pem");
    writeFileSync(key, pub);
    symlinkSync(key, keyLink);
    assert.equal(verifyThreatData(dir, keyLink).ok, true);
    const artifact = join(dir, "db");
    const target = join(dir, "fixture");
    writeFileSync(target, "fixture");
    rmSync(artifact);
    symlinkSync(target, artifact);
    const rejected = verifyThreatData(dir, keyLink);
    assert.ok(!rejected.ok);
    assert.equal(rejected.status, "unsupported");
  },
);
