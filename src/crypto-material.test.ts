import assert from "node:assert/strict";
import { createECDH, generateKeyPairSync, randomBytes } from "node:crypto";
import { describe, it } from "node:test";

import { ageFinding, isBinaryMaterial, scanCryptoMaterial } from "./crypto-material.js";

// Shape-only fixtures, made at run time: no key, armor marker or ciphertext is a literal here,
// so this file does not look like a secret to a scanner.
const BEGIN = (label: string) => `-----${"BEGIN"} ${label}-----`;
const END = (label: string) => `-----${"END"} ${label}-----`;
const spki = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) =>
  key.export({ type: "spki", format: "pem" }).toString();
const scan = (text: string | Buffer, file = "f.txt") =>
  scanCryptoMaterial(Buffer.isBuffer(text) ? text : Buffer.from(text), file);

/** An SSH wire-format string (RFC 4251 5). */
const wire = (b: Buffer | string) => {
  const v = Buffer.isBuffer(b) ? b : Buffer.from(b);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(v.length);
  return Buffer.concat([len, v]);
};
const mpint = (b: Buffer) => wire(b[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);

function sshEd25519Blob(): Buffer {
  const x = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!;
  return Buffer.concat([wire("ssh-ed25519"), wire(Buffer.from(x, "base64url"))]);
}
function sshRsaBlob(bits: number): Buffer {
  const jwk = generateKeyPairSync("rsa", { modulusLength: bits }).publicKey.export({
    format: "jwk",
  });
  return Buffer.concat([
    wire("ssh-rsa"),
    mpint(Buffer.from(jwk.e!, "base64url")),
    mpint(Buffer.from(jwk.n!, "base64url")),
  ]);
}

/** An OpenPGP armored block: a header line, a blank line, base64, and a CRC line. */
const armor = (label: string, bytes: Buffer) =>
  `${BEGIN(label)}\nComment: shape only\n\n${bytes.toString("base64")}\n=AAAA\n${END(label)}\n`;
/** A new-format packet (RFC 9580 4.2.1) with a one-octet length. */
const packet = (tag: number, body: Buffer) =>
  Buffer.concat([Buffer.from([0xc0 | tag, body.length]), body]);
const TIME = Buffer.from([0x66, 0, 0, 0]);
const ED25519_OID = Buffer.from("2b06010401da470f01", "hex");
const CV25519_OID = Buffer.from("2b060104019755010501", "hex");
const pgpEdDsaKey = () =>
  Buffer.concat([
    Buffer.from([4]),
    TIME,
    Buffer.from([22, ED25519_OID.length]),
    ED25519_OID,
    Buffer.from([1, 7, 0x40]),
    randomBytes(32),
  ]);
const pgpEcdhSubkey = () =>
  Buffer.concat([
    Buffer.from([4]),
    TIME,
    Buffer.from([18, CV25519_OID.length]),
    CV25519_OID,
    Buffer.from([1, 7, 0x40]),
    randomBytes(32),
  ]);
/** RSA with a 2048-bit modulus count; the long packet needs a two-octet length (192..8383). */
function pgpRsaKey(bits: number): Buffer {
  const body = Buffer.concat([
    Buffer.from([4]),
    TIME,
    Buffer.from([1, bits >> 8, bits & 0xff]),
    randomBytes(bits / 8),
    Buffer.from([0, 17, 1, 0, 1]),
  ]);
  const len = body.length - 192;
  return Buffer.concat([Buffer.from([0xc6, (len >> 8) + 192, len & 0xff]), body]);
}

const b64 = (n: number) => randomBytes(n).toString("base64").replace(/=+$/, "");
/** An age v1 header, hand-written from the age spec (C2SP age.md). */
const ageHeader = (...stanzas: string[]) =>
  `age-encryption.org/v1\n${stanzas.map((s) => `-> ${s}\n${b64(32)}\n`).join("")}--- ${b64(32)}\n`;

describe("crypto material: PEM and OpenSSH", () => {
  it("names a PEM public key's algorithm and size, with kit's floor", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    const ed = generateKeyPairSync("ed25519").publicKey;
    const x = generateKeyPairSync("x25519").publicKey;
    const found = scan(`${spki(rsa)}\n${spki(ec)}\n${spki(ed)}\n${spki(x)}`);
    assert.deepEqual(
      found.map((m) => [m.algorithm, m.risk, m.note]),
      [
        ["RSA-2048", "authenticity", "under kit's 3072-bit floor"],
        ["EC P-256", "authenticity", undefined],
        ["Ed25519", "authenticity", undefined],
        ["X25519", "confidentiality", undefined],
      ],
    );
    assert.equal(found[0]?.line, 1);
    assert.ok(found.every((m) => m.format === "PEM" && m.what === "public key"));
  });

  it("names a private key by its label only and leaves it to the secrets scan", () => {
    const pkcs8 = generateKeyPairSync("rsa", { modulusLength: 2048 })
      .privateKey.export({ type: "pkcs8", format: "pem" })
      .toString();
    const sec1 = generateKeyPairSync("ec", { namedCurve: "P-256" })
      .privateKey.export({ type: "sec1", format: "pem" })
      .toString();
    const found = scan(`${pkcs8}${sec1}`);
    assert.deepEqual(
      found.map((m) => [m.what, m.algorithm, m.risk]),
      [
        ["private key", "PKCS#8 (algorithm not read)", "private"],
        ["private key", "EC", "private"],
      ],
    );
  });

  it("reads the public part an OpenSSH private key stores in clear", () => {
    const pub = sshEd25519Blob();
    const body = Buffer.concat([
      Buffer.from("openssh-key-v1\0"),
      wire("none"),
      wire("none"),
      wire(""),
      Buffer.from([0, 0, 0, 1]),
      wire(pub),
      wire(randomBytes(64)), // stands in for the private section, never read
    ]);
    const label = "OPENSSH PRIVATE KEY";
    const found = scan(`${BEGIN(label)}\n${body.toString("base64")}\n${END(label)}\n`);
    assert.deepEqual(
      found.map((m) => [m.format, m.what, m.algorithm, m.risk]),
      [["OpenSSH", "private key", "Ed25519", "private"]],
    );
  });

  it("reads authorized_keys and allowed_signers lines, and skips a line whose blob disagrees", () => {
    const ed = sshEd25519Blob().toString("base64");
    const rsa = sshRsaBlob(2048).toString("base64");
    const text = [
      `ssh-ed25519 ${ed} me@laptop`,
      `dev@example.com namespaces="git" ssh-rsa ${rsa}`,
      `ssh-rsa ${ed} mislabeled`,
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... a docs example",
    ].join("\n");
    const found = scan(text, "allowed_signers");
    assert.deepEqual(
      found.map((m) => [m.line, m.algorithm, m.risk, m.note]),
      [
        [1, "Ed25519", "authenticity", undefined],
        [2, "RSA-2048", "authenticity", "under kit's 3072-bit floor"],
      ],
    );
  });

  it("reports a PEM public key node cannot parse as not recognised, never guessed", () => {
    const found = scan(`${BEGIN("PUBLIC KEY")}\nbm90IGEga2V5\n${END("PUBLIC KEY")}\n`);
    assert.deepEqual(
      found.map((m) => [m.algorithm, m.risk]),
      [["not recognised", "unknown"]],
    );
  });

  it("names an ML-KEM key as post-quantum where node has it", (t) => {
    let kem;
    try {
      kem = generateKeyPairSync("ml-kem-768" as "ed25519").publicKey;
    } catch {
      return t.skip(`node ${process.version} has no ML-KEM in node:crypto (from v24.7)`);
    }
    const found = scan(spki(kem));
    assert.deepEqual(
      found.map((m) => [m.algorithm, m.risk]),
      [["ML-KEM-768", "none"]],
    );
  });
});

describe("crypto material: OpenPGP", () => {
  it("names each key and subkey of an armored public key, with curve or size", () => {
    const bytes = Buffer.concat([
      packet(6, pgpEdDsaKey()),
      packet(13, Buffer.from("me <me@example.com>")),
      packet(14, pgpEcdhSubkey()),
      pgpRsaKey(2048),
    ]);
    const found = scan(armor("PGP PUBLIC KEY BLOCK", bytes), "maintainer.asc");
    assert.deepEqual(
      found.map((m) => [m.algorithm, m.risk, m.note]),
      [
        ["EdDSA Ed25519", "authenticity", undefined],
        ["ECDH Curve25519 subkey", "confidentiality", undefined],
        ["RSA-2048", "authenticity", "under kit's 3072-bit floor"],
      ],
    );
  });

  it("names an armored message's recipients and calls it ciphertext", () => {
    const pkesk = Buffer.concat([Buffer.from([3]), randomBytes(8), Buffer.from([18])]);
    const skesk = Buffer.from([4, 9, 3, 2]);
    const oldFormat = (tag: number, body: Buffer) =>
      Buffer.concat([Buffer.from([0x80 | (tag << 2), body.length]), body]);
    const msg = Buffer.concat([oldFormat(1, pkesk), oldFormat(3, skesk)]);
    const [found] = scan(armor("PGP MESSAGE", msg));
    assert.equal(found?.what, "ciphertext");
    assert.equal(found?.algorithm, "ECDH, passphrase (S2K)");
    assert.equal(found?.risk, "confidentiality");
    assert.equal(found?.count, 2);
  });

  it("does not parse an armored private key", () => {
    const [found] = scan(armor("PGP PRIVATE KEY BLOCK", randomBytes(40)));
    assert.equal(found?.risk, "private");
    assert.equal(found?.algorithm, "OpenPGP (not read)");
  });
});

describe("crypto material: age, dotenvx and kit memory", () => {
  it("reads a binary age file's recipient stanza types up to the MAC line", () => {
    const header = ageHeader(`X25519 ${b64(32)}`, `ssh-ed25519 ${b64(4)} ${b64(32)}`);
    const file = Buffer.concat([Buffer.from(header), randomBytes(64), Buffer.from([0])]);
    assert.equal(isBinaryMaterial(file), true);
    const [found] = scan(file, "secrets.age");
    assert.equal(found?.format, "age");
    assert.equal(found?.what, "ciphertext");
    assert.equal(found?.algorithm, "X25519, ssh-ed25519 (X25519)");
    assert.equal(found?.risk, "confidentiality");
    assert.equal(found?.count, 2);
  });

  it("calls a passphrase-only age file safe from Shor and a hybrid one safe only without X25519", () => {
    assert.equal(ageFinding("a", 1, ageHeader(`scrypt ${b64(16)} 18`)).risk, "none");
    assert.equal(ageFinding("a", 1, ageHeader(`mlkem768x25519 ${b64(32)}`)).risk, "none");
    const dual = ageFinding("a", 1, ageHeader(`mlkem768x25519 ${b64(32)}`, `X25519 ${b64(32)}`));
    assert.equal(dual.risk, "confidentiality", "an X25519 stanza alone opens the file");
    const plugin = ageFinding("a", 1, ageHeader(`piv-p256 ${b64(4)} ${b64(33)}`, "x-grease"));
    assert.equal(plugin.algorithm, "piv-p256 (not recognised)");
    assert.equal(plugin.risk, "unknown");
    assert.equal(plugin.count, 1, "a grease stanza is not a recipient");
  });

  it("reads an ASCII-armored age file", () => {
    const label = "AGE ENCRYPTED FILE";
    const bytes = Buffer.from(ageHeader(`X25519 ${b64(32)}`) + "payload");
    const [found] = scan(`${BEGIN(label)}\n${bytes.toString("base64")}\n${END(label)}\n`);
    assert.equal(found?.algorithm, "X25519");
  });

  it("counts dotenvx ciphertext and names the curve, never the values", () => {
    const pub = createECDH("secp256k1").generateKeys("hex", "compressed");
    const text = [
      "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/",
      `DOTENV_PUBLIC_KEY="${pub}"`,
      `API_TOKEN="encrypted:${b64(90)}"`,
      `export DB_URL=encrypted:${b64(90)}`,
      "PORT=3000",
    ].join("\n");
    const found = scan(text, ".env");
    assert.deepEqual(
      found.map((m) => [m.line, m.format, m.what, m.algorithm, m.risk, m.count]),
      [[2, "dotenvx", "ciphertext", "ECIES secp256k1", "confidentiality", 2]],
    );
    assert.ok(!JSON.stringify(found).includes(pub), "the public key is not printed either");
  });

  it("names a dotenvx private key without reading it", () => {
    const found = scan(`DOTENV_PRIVATE_KEY="${randomBytes(32).toString("hex")}"\n`, ".env.keys");
    assert.deepEqual(
      found.map((m) => [m.what, m.risk]),
      [["private key", "private"]],
    );
  });

  it("reads kit's memory blob magic and kitmem-pub recipients", () => {
    const v5 = Buffer.concat([Buffer.from("KITMEM05"), randomBytes(48)]);
    const v2 = Buffer.concat([Buffer.from("KITMEM02"), randomBytes(48)]);
    assert.equal(scan(v5)[0]?.risk, "confidentiality");
    assert.equal(scan(v5)[0]?.algorithm, "X25519 + AES-256-GCM");
    assert.equal(scan(v2)[0]?.risk, "none");
    const pub = `kitmem-pub-${randomBytes(32).toString("base64url")}`;
    const [found] = scan(`[memory.sync]\nrecipient = "${pub}"\n`, ".kit.toml");
    assert.deepEqual(
      [found?.line, found?.algorithm, found?.risk],
      [2, "X25519 (memory-sync recipient)", "confidentiality"],
    );
  });

  it("finds nothing in ordinary text", () => {
    assert.deepEqual(scan("const x = 1;\n// encrypted values live elsewhere\n"), []);
  });
});
