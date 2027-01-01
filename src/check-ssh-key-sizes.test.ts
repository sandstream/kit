/**
 * kit-research rsa-2048-ai-lab-rumor-vs-kit: kit never read an SSH key's type or size, so a 1024-bit
 * RSA key was listed like an Ed25519 key. The owner set a 3072-bit RSA floor (2026-12-02); here it is
 * a warning. Every key is generated in the test: no private key is committed.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkSshKeySizes, findSshKeys, judgeSshKeys } from "./check-ssh-key-sizes.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const str = (v: Buffer | string) => {
  const b = Buffer.isBuffer(v) ? v : Buffer.from(v);
  return Buffer.concat([u32(b.length), b]);
};
const mpint = (b64url: string) => {
  const b = Buffer.from(b64url, "base64url");
  return str(b[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);
};

/** The SSH wire-format public key blob of a node key. */
function sshBlob(key: KeyObject): Buffer {
  const jwk = key.export({ format: "jwk" });
  if (key.asymmetricKeyType === "rsa") {
    return Buffer.concat([str("ssh-rsa"), mpint(jwk.e!), mpint(jwk.n!)]);
  }
  return Buffer.concat([str("ssh-ed25519"), str(Buffer.from(jwk.x!, "base64url"))]);
}

/** An OpenSSH key file: the clear public key, then filler where the (encrypted) private part is. */
function opensshFile(key: KeyObject, cipher: string): string {
  const body = Buffer.concat([
    Buffer.from("openssh-key-v1\0", "latin1"),
    str(cipher),
    str(cipher === "none" ? "none" : "bcrypt"),
    str(cipher === "none" ? "" : Buffer.concat([str(randomBytes(16)), u32(16)])),
    u32(1),
    str(sshBlob(key)),
    str(randomBytes(64)),
  ]);
  const kind = ["OPENSSH", "PRIVATE", "KEY"].join(" ");
  return `-----BEGIN ${kind}-----\n${body.toString("base64")}\n-----END ${kind}-----\n`;
}

const rsa = (bits: number) => generateKeyPairSync("rsa", { modulusLength: bits });

function home(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "kit-ssh-size-"));
  t.after(() => rmTemp(dir));
  mkdirSync(join(dir, ".ssh"));
  const put = (name: string, body: string) => writeFileSync(join(dir, ".ssh", name), body);
  return { dir, put };
}

describe("SSH key types and sizes in the home directory", () => {
  it("reads the type and size of OpenSSH, PEM and encrypted keys, and warns on RSA under 3072", (t) => {
    const { dir, put } = home(t);
    put("id_ed25519", opensshFile(generateKeyPairSync("ed25519").publicKey, "aes256-ctr"));
    put("work_rsa", opensshFile(rsa(1024).publicKey, "none"));
    const pkcs1 = rsa(2048).privateKey.export({ type: "pkcs1", format: "pem" }).toString();
    put("id_rsa", pkcs1);
    const big = rsa(3072).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    put("big_rsa", big);
    const legacy = rsa(2048);
    const enc = { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" } as const;
    put("legacy_enc", legacy.privateKey.export(enc).toString());
    put("legacy_enc.pub", `ssh-rsa ${sshBlob(legacy.publicKey).toString("base64")} me@host\n`);
    put("lost_enc", rsa(1024).privateKey.export(enc).toString());
    put("notes.txt", "not a key");

    const keys = findSshKeys(dir);
    const by = Object.fromEntries(keys.map((k) => [k.shown, `${k.type} ${k.bits ?? ""}`.trim()]));
    assert.deepEqual(by, {
      "~/.ssh/big_rsa": "RSA 3072",
      "~/.ssh/id_ed25519": "Ed25519",
      "~/.ssh/id_rsa": "RSA 2048",
      "~/.ssh/legacy_enc": "RSA 2048",
      "~/.ssh/lost_enc": "unknown",
      "~/.ssh/work_rsa": "RSA 1024",
    });
    const [row] = judgeSshKeys(keys);
    assert.equal(row!.status, "warn");
    assert.match(row!.detail, /^3 RSA key\(s\) under the 3072-bit floor: /);
    assert.match(row!.detail, /~\/\.ssh\/work_rsa \(RSA 1024\)/);
    assert.match(row!.detail, /~\/\.ssh\/lost_enc \(type unknown: encrypted, no \.pub beside it\)/);
    // NIST allows no new Ed25519 signature after 2027, so it is not what a new key should be.
    assert.match(row!.suggestion ?? "", /ssh-keygen -t ecdsa -b 384/);
    assert.doesNotMatch(row!.suggestion ?? "", /-t ed25519/);
  });

  it("passes with the types named when no RSA key is under the floor, or when there is no key", (t) => {
    const { dir, put } = home(t);
    assert.deepEqual(
      checkSshKeySizes(dir).map((r) => [r.status, r.detail]),
      [["pass", "no private key in ~/.ssh"]],
    );
    put("id_ed25519", opensshFile(generateKeyPairSync("ed25519").publicKey, "none"));
    put("id_rsa", opensshFile(rsa(3072).publicKey, "aes256-ctr"));
    const [row] = checkSshKeySizes(dir);
    assert.equal(row!.status, "pass");
    assert.equal(
      row!.detail,
      "2 private key(s): ~/.ssh/id_ed25519 (Ed25519); ~/.ssh/id_rsa (RSA 3072)",
    );
  });

  it("is a single pass row for a home with no ~/.ssh", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-ssh-size-none-"));
    t.after(() => rmTemp(dir));
    assert.equal(checkSshKeySizes(dir)[0]!.status, "pass");
  });
});

describe("a DSA key", () => {
  it("warns whatever its size, and is named as DSA", () => {
    for (const bits of [1024, 3072]) {
      const [row] = judgeSshKeys([{ shown: "~/.ssh/id_dsa", type: "DSA", bits }]);
      assert.equal(row!.status, "warn");
      assert.ok(
        row!.detail?.includes(
          `1 DSA key(s), which NIST disallows for signing: ~/.ssh/id_dsa (DSA ${bits})`,
        ),
        row!.detail,
      );
      assert.doesNotMatch(row!.detail ?? "", /RSA key/);
    }
  });
});
