import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { Readable } from "node:stream";
import { checkSignatures, sigFormat, type SignedFile } from "./release-signature.js";

const DATA = Buffer.from("release bytes");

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

const file = (signatures: Record<string, string>, data = DATA): SignedFile => ({
  label: "tool.tgz",
  bytes: () => Readable.from([data]),
  signatures,
});

describe("release signatures", () => {
  it("verifies minisign with the user's key, and fails another key or other bytes", async () => {
    const { pub, key, id } = minisignPair();
    const signed = file({ ".minisig": minisig(DATA, key, id) });
    assert.equal((await checkSignatures([signed], { minisignKey: pub })).status, "pass");
    const other = minisignPair().pub;
    assert.equal((await checkSignatures([signed], { minisignKey: other })).status, "fail");
    const tampered = file({ ".minisig": minisig(DATA, key, id) }, Buffer.from("other"));
    assert.equal((await checkSignatures([tampered], { minisignKey: pub })).status, "fail");
  });

  it("verifies a cosign key signature on a later file (the checksum list), and fails a wrong one", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const sig = sign("sha256", DATA, privateKey).toString("base64");
    const r = await checkSignatures([file({}), file({ ".sig": sig })], { cosignKey: pem });
    assert.equal(r.status, "pass", r.detail);
    const bad = sign("sha256", Buffer.from("x"), privateKey).toString("base64");
    assert.equal(
      (await checkSignatures([file({ ".sig": bad })], { cosignKey: pem })).status,
      "fail",
    );
  });

  it("is unverified for OpenPGP or no key, and fails a key with no signature", async () => {
    const asc = await checkSignatures([file({ ".asc": "-----BEGIN PGP SIGNATURE-----" })], {});
    assert.equal(asc.status, "unverified");
    assert.match(asc.detail, /OpenPGP/);
    assert.equal((await checkSignatures([file({})], {})).status, "unverified");
    const keyOnly = await checkSignatures([file({})], { minisignKey: minisignPair().pub });
    assert.equal(keyOnly.status, "fail");
  });
});

/** A cosign `sign-blob --key` signature over DATA: SHA-256 for RSA and ECDSA, pure Ed25519 (cosign's default). */
function cosignPair(type: "rsa" | "ec" | "ed25519", option: number | string = 0) {
  const { publicKey, privateKey } =
    type === "rsa"
      ? generateKeyPairSync("rsa", { modulusLength: option as number })
      : type === "ec"
        ? generateKeyPairSync("ec", { namedCurve: option as string })
        : generateKeyPairSync("ed25519");
  const sig = sign(type === "ed25519" ? null : "sha256", DATA, privateKey).toString("base64");
  return { pem: publicKey.export({ type: "spki", format: "pem" }).toString(), sig };
}

const cosign = async (pair: { pem: string; sig: string }) =>
  checkSignatures([file({ ".sig": pair.sig })], { cosignKey: pair.pem });

describe("cosign key type and size", () => {
  it("refuses an RSA key under 3072 bits even when its signature verifies, and names the size", async () => {
    for (const bits of [1024, 2048]) {
      const r = await cosign(cosignPair("rsa", bits));
      assert.equal(r.status, "fail", r.detail);
      assert.match(r.detail, new RegExp(`RSA ${bits}-bit key.*3072-bit floor`));
    }
  });

  it("passes RSA 3072, ECDSA P-256/P-384/P-521 and Ed25519 keys, naming the key in the pass line", async () => {
    const cases: [ReturnType<typeof cosignPair>, RegExp][] = [
      [cosignPair("rsa", 3072), /RSA 3072/],
      [cosignPair("ec", "P-256"), /ECDSA P-256/],
      [cosignPair("ec", "P-384"), /ECDSA P-384/],
      [cosignPair("ec", "P-521"), /ECDSA P-521/],
      [cosignPair("ed25519"), /Ed25519/],
    ];
    for (const [pair, named] of cases) {
      const r = await cosign(pair);
      assert.equal(r.status, "pass", r.detail);
      assert.match(r.detail, named);
    }
  });

  it("refuses key types cosign does not import (secp256k1, P-224, Ed448)", async () => {
    for (const pair of [cosignPair("ec", "secp256k1"), cosignPair("ec", "P-224")]) {
      const r = await cosign(pair);
      assert.equal(r.status, "fail", r.detail);
      assert.match(r.detail, /cosign keys are/);
    }
    const ed448 = generateKeyPairSync("ed448");
    const r = await cosign({
      pem: ed448.publicKey.export({ type: "spki", format: "pem" }).toString(),
      sig: sign(null, DATA, ed448.privateKey).toString("base64"),
    });
    assert.equal(r.status, "fail", r.detail);
    assert.match(r.detail, /key type ed448; cosign keys are/);
  });
});

describe("sigFormat: a .sig is read by its content", () => {
  it("tells OpenPGP (armored or a packet tag) from cosign base64 and from other binary", () => {
    assert.equal(
      sigFormat("-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n"),
      "openpgp",
    );
    assert.equal(sigFormat("\x89\x02\x33"), "openpgp");
    assert.equal(sigFormat("\xc2\x75\x04"), "openpgp");
    assert.equal(sigFormat("MEUCIQD1fixture+/=\n"), "cosign");
    assert.equal(sigFormat("�\u0002binary"), "binary");
  });

  it("an armored .sig is unsupported OpenPGP, not a cosign check, with or without a key", async () => {
    const pgp = file({
      ".sig": "-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n",
    });
    const none = await checkSignatures([pgp], {});
    assert.equal(none.status, "unverified");
    assert.match(none.detail, /signature present, not verified \(OpenPGP is not supported\)/);
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const keyed = await checkSignatures([pgp], {
      cosignKey: publicKey.export({ type: "spki", format: "pem" }).toString(),
    });
    assert.doesNotMatch(keyed.detail, /does not verify/);
    assert.match(keyed.detail, /OpenPGP, not supported/);
  });
});
