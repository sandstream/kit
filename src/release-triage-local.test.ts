/**
 * `kit triage release <file>` on a local file reads the signature and checksum files next to it, as
 * the URL path reads them next to the URL. Before, a local file was never looked beside, and the
 * signature row said "no signature is published" while a `.sig` sat next to its SHA256SUMS. A `.sig`
 * is read by its content: an OpenPGP one (armored or binary, as HashiCorp publishes) is reported as
 * present and unsupported, never checked as cosign. Shape-only fixtures, generated here; nothing is
 * fetched (deps.fetchText fails the test).
 */
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { triageRelease, type ReleaseDeps, type ReleaseOptions } from "./release-triage.js";
import { checksumUrls } from "./release-sources.js";
import { makeZip } from "./release-fixtures.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ASSET = "terraform_0.0.1_linux_amd64.zip";
const SUMS = "terraform_0.0.1_SHA256SUMS";
const BYTES = makeZip([{ name: "README", mode: 0o644, data: "fixture" }]);
const SHA = createHash("sha256").update(BYTES).digest("hex");
const ARMORED =
  "-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEEfixture\n=abcd\n-----END PGP SIGNATURE-----\n";

const noNetwork: ReleaseDeps = {
  githubApi: null,
  fetchText: async (u) => assert.fail(`fetched ${u}`),
  getJson: async (u) => assert.fail(`fetched ${u}`),
  age: async () => assert.fail("age asked for a local file"),
};

function minisignPair(): { pub: string; key: KeyObject; id: Buffer } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const x = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  const id = Buffer.from("0123456789abcdef", "hex");
  const raw = Buffer.concat([Buffer.from("Ed"), id, x]).toString("base64");
  return { pub: `untrusted comment: minisign public key\n${raw}\n`, key: privateKey, id };
}

function minisig(data: Buffer, key: KeyObject, id: Buffer, trusted = "timestamp:1"): string {
  const sig = sign(null, createHash("blake2b512").update(data).digest(), key);
  const global = sign(null, Buffer.concat([sig, Buffer.from(trusted)]), key);
  const line = Buffer.concat([Buffer.from("ED"), id, sig]).toString("base64");
  return `untrusted comment: sig\n${line}\ntrusted comment: ${trusted}\n${global.toString("base64")}\n`;
}

let dir: string;
let file: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "kit-release-local-"));
  file = join(dir, ASSET);
  writeFileSync(file, BYTES);
});
afterEach(() => rmTemp(dir));

const opts = (o: Partial<ReleaseOptions> = {}): ReleaseOptions => ({ accept: [], ...o });
const check = (r: { checks: { name: string; status: string; detail: string }[] }, name: string) =>
  r.checks.find((c) => c.name === name)!;
const sumsText = () => `${SHA}  ${ASSET}\n${"0".repeat(64)}  terraform_0.0.1_darwin_arm64.zip\n`;

describe("kit triage release on a local file: what lies next to it", () => {
  it("finds <name>_<version>_SHA256SUMS and reports an armored .sig beside it as OpenPGP, not 'none published'", async () => {
    writeFileSync(join(dir, SUMS), sumsText());
    writeFileSync(join(dir, `${SUMS}.sig`), ARMORED);
    const r = await triageRelease({ url: null, file }, opts(), noNetwork);
    assert.equal(check(r, "checksum").status, "pass");
    assert.match(check(r, "checksum").detail, /terraform_0\.0\.1_SHA256SUMS/);
    const s = check(r, "signature");
    assert.equal(s.status, "unverified");
    assert.match(s.detail, /signature present, not verified \(OpenPGP is not supported\)/);
    assert.match(s.detail, /terraform_0\.0\.1_SHA256SUMS\.sig/);
    assert.doesNotMatch(s.detail, /no signature/);
    assert.equal(r.passed, false);
  });

  it("reads the signature next to a --checksum file, and a binary OpenPGP .sig is not a cosign failure", async () => {
    const sums = join(dir, SUMS);
    writeFileSync(sums, sumsText());
    // A binary OpenPGP signature starts with a signature packet tag: 0x89 (old format), or 0xC2.
    writeFileSync(`${sums}.sig`, Buffer.from([0x89, 0x02, 0x33, 0x04, 0x00, 0x01, 0x08, 0xff]));
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const plain = await triageRelease(
      { url: null, file },
      opts({ shasumsText: sumsText(), shasumsPath: sums }),
      noNetwork,
    );
    assert.match(
      check(plain, "signature").detail,
      /signature present, not verified \(OpenPGP is not supported\)/,
    );
    const keyed = await triageRelease(
      { url: null, file },
      opts({ shasumsText: sumsText(), shasumsPath: sums, cosignKey: pem }),
      noNetwork,
    );
    const s = check(keyed, "signature");
    assert.equal(s.status, "fail");
    assert.doesNotMatch(s.detail, /does not verify with the given cosign key/);
    assert.match(s.detail, /no cosign \.sig .*OpenPGP, not supported/);
  });

  it("verifies a minisign signature next to the local file with the key given", async () => {
    const { pub, key, id } = minisignPair();
    writeFileSync(`${file}.minisig`, minisig(BYTES, key, id));
    const good = await triageRelease({ url: null, file }, opts({ minisignKey: pub }), noNetwork);
    assert.equal(check(good, "signature").status, "pass");
    const other = await triageRelease(
      { url: null, file },
      opts({ minisignKey: minisignPair().pub }),
      noNetwork,
    );
    assert.equal(check(other, "signature").status, "fail");
  });

  it("fails a local checksum list that names the asset with another hash", async () => {
    writeFileSync(join(dir, "SHA256SUMS"), `${"1".repeat(64)}  ${ASSET}\n`);
    const r = await triageRelease({ url: null, file }, opts(), noNetwork);
    assert.equal(check(r, "checksum").status, "fail");
  });

  it("says 'no signature found' only when there is none", async () => {
    const r = await triageRelease({ url: null, file }, opts(), noNetwork);
    assert.equal(
      check(r, "signature").detail,
      "no signature found next to the asset or its checksum file",
    );
    assert.equal(check(r, "checksum").status, "unverified");
  });
});

describe("kit triage release off GitHub: checksum list guesses", () => {
  it("adds <name>_<version>_SHA256SUMS for a HashiCorp-style asset name", () => {
    const urls = checksumUrls(`https://releases.example/terraform/0.0.1/${ASSET}`, ASSET, null);
    assert.ok(urls.includes(`https://releases.example/terraform/0.0.1/${SUMS}`), urls.join(" "));
  });
});
