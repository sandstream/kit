import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isCryptoSource, scanCryptoText, type CryptoUse } from "./crypto-inventory.js";

const brief = (uses: CryptoUse[]) => uses.map((u) => `${u.line} ${u.algorithm} ${u.status}`);

// The shape of the fixture in kit-research `oncd-nsa-cisa-ai-crypto-statement-vs-kit`.
const NOTE_FIXTURE = `const crypto = require("node:crypto");
const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
const h = crypto.createHash("md5").update("x").digest("hex");
const s = crypto.createHash("sha1").update("x").digest("hex");
const c = crypto.createCipheriv("des-ede3-cbc", Buffer.alloc(24), Buffer.alloc(8));
const e = crypto.createECDH("prime256v1");
`;

describe("crypto inventory: Node", () => {
  it("finds all five uses in the research note's fixture, with line, class and reason", () => {
    const uses = scanCryptoText(NOTE_FIXTURE, "src/app.js");
    assert.deepEqual(brief(uses), [
      "2 RSA-1024 broken",
      "3 MD5 broken",
      "4 SHA-1 ok",
      "5 3DES-CBC broken",
      "6 ECDH prime256v1 quantum-vulnerable",
    ]);
    assert.equal(uses[0]?.reason, "RSA key under 2048 bits");
    assert.equal(uses[3]?.mode, "cbc");
    assert.equal(uses[4]?.curve, "prime256v1");
  });

  it("reads sizes and curves from a call that spans lines; 2048-bit RSA is under the floor, not broken", () => {
    const text = `generateKeyPairSync("ec", {\n  namedCurve: "P-256",\n});\ngenerateKeyPairSync("rsa", {\n  modulusLength: 2048,\n});\n`;
    assert.deepEqual(brief(scanCryptoText(text, "k.ts")), [
      "1 EC P-256 quantum-vulnerable",
      "4 RSA-2048 under-floor",
    ]);
    const floor = scanCryptoText(text, "k.ts")[1];
    assert.equal(floor?.reason, "RSA key under kit's 3072-bit floor");
    const big = `generateKeyPairSync("rsa", { modulusLength: 3072 });\ngenerateKeyPairSync("dsa", { modulusLength: 2048 });\n`;
    assert.deepEqual(brief(scanCryptoText(big, "b.ts")), [
      "1 RSA-3072 quantum-vulnerable",
      "2 DSA-2048 under-floor",
    ]);
  });

  it("classifies SHA-1 as broken in a signature but not in an HMAC, and names KDF digests", () => {
    const text = `createSign("RSA-SHA1");\ncreateHmac("sha1", k);\ncreateVerify("sha256");\npbkdf2Sync(p, "salt", 1, 64, "sha512");\nhkdfSync("sha256", a, b, c, 32);\n`;
    assert.deepEqual(brief(scanCryptoText(text, "s.mjs")), [
      "1 SHA-1 signature with RSA broken",
      "2 HMAC-SHA-1 ok",
      "3 SHA-256 signature quantum-vulnerable",
      "4 PBKDF2-SHA-512 ok",
      "5 HKDF-SHA-256 ok",
    ]);
  });

  it("lists modern primitives as ok and the curve ones as quantum-vulnerable", () => {
    const text = `createCipheriv("aes-256-gcm", k, iv);\ncreateCipheriv("chacha20-poly1305", k, iv);\ngenerateKeyPairSync("ed25519");\ngenerateKeyPairSync("x25519");\ngetDiffieHellman("modp2");\ncreateCipheriv("rc4", k, null);\n`;
    const uses = scanCryptoText(text, "c.ts");
    assert.deepEqual(brief(uses), [
      "1 AES-256-GCM ok",
      "2 ChaCha20 ok",
      "3 Ed25519 quantum-vulnerable",
      "4 X25519 quantum-vulnerable",
      "5 DH-1024 broken",
      "6 RC4 broken",
    ]);
    assert.equal(uses[0]?.primitive, "ae");
    assert.equal(uses[1]?.primitive, "ae");
  });

  it("reads the other name of Node's Diffie-Hellman groups", () => {
    const uses = scanCryptoText(`crypto.createDiffieHellmanGroup("modp2");\n`, "d.js");
    assert.deepEqual(brief(uses), ["1 DH-1024 broken"]);
  });

  it("names post-quantum algorithms, and does not take ML-DSA for DSA", () => {
    const js = `generateKeyPairSync("ml-kem-768");\ngenerateKeyPairSync("slh-dsa-shake-128s");\nsubtle.generateKey({ name: "ML-DSA-65" });\n`;
    const uses = scanCryptoText(js, "q.ts");
    assert.deepEqual(brief(uses), ["1 ML-KEM-768 ok", "2 SLH-DSA-SHAKE-128S ok", "3 ML-DSA-65 ok"]);
    assert.deepEqual(
      uses.map((u) => u.primitive),
      ["kem", "signature", "signature"],
    );
    const java = `Signature.getInstance("ML-DSA");\nKeyPairGenerator.getInstance("ML-KEM-1024");\n`;
    assert.deepEqual(brief(scanCryptoText(java, "Q.java")), ["1 ML-DSA ok", "2 ML-KEM-1024 ok"]);
    assert.deepEqual(brief(scanCryptoText(`import "crypto/mlkem"\n`, "q.go")), ["1 ML-KEM ok"]);
  });

  it("skips comment lines and algorithms passed in a variable", () => {
    const text = `// createHash("md5") is what we used to do\n * createHash("md5")\ncreateHash(algo);\n`;
    assert.deepEqual(scanCryptoText(text, "x.ts"), []);
  });
});

describe("crypto inventory: other languages", () => {
  it("Python: hashlib, PyCryptodome imports and key sizes, cryptography", () => {
    const text = `import hashlib\nh = hashlib.md5(b"x")\nfrom Crypto.Cipher import DES, AES\nk = RSA.generate(1024)\nkey = rsa.generate_private_key(public_exponent=65537, key_size=4096)\nc = algorithms.TripleDES(k)\n# hashlib.md5()\n`;
    assert.deepEqual(brief(scanCryptoText(text, "app.py")), [
      "2 MD5 broken",
      "3 DES broken",
      "3 AES ok",
      "4 RSA-1024 broken",
      "5 RSA-4096 quantum-vulnerable",
      "6 3DES broken",
    ]);
  });

  it("Go: crypto imports, rsa.GenerateKey sizes and curves", () => {
    const text = `import (\n\t"crypto/md5"\n\t"crypto/des"\n\t"golang.org/x/crypto/curve25519"\n)\nk, _ := rsa.GenerateKey(rand.Reader, 1024)\nc := elliptic.P256()\n`;
    assert.deepEqual(brief(scanCryptoText(text, "main.go")), [
      "2 MD5 broken",
      "3 DES broken",
      "4 X25519 quantum-vulnerable",
      "6 RSA-1024 broken",
      "7 EC P256 quantum-vulnerable",
    ]);
  });

  it("Java: digests, transformations with mode, key pair sizes and signatures", () => {
    const text = `MessageDigest.getInstance("SHA-1");\nCipher.getInstance("DESede/CBC/PKCS5Padding");\nKeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(1024);\nSignature.getInstance("SHA1withRSA");\nMac.getInstance("HmacSHA256");\nCipher.getInstance("AES/GCM/NoPadding");\nKeyAgreement.getInstance("ECDH");\n`;
    assert.deepEqual(brief(scanCryptoText(text, "Crypto.java")), [
      "1 SHA-1 ok",
      "2 3DES-CBC broken",
      "3 RSA-1024 broken",
      "5 SHA-1 signature with RSA broken",
      "6 HMAC-SHA-256 ok",
      "7 AES-GCM ok",
      "8 ECDH quantum-vulnerable",
    ]);
  });

  it("Ruby, PHP and C#", () => {
    assert.deepEqual(brief(scanCryptoText(`Digest::MD5.hexdigest(x)\n`, "a.rb")), ["1 MD5 broken"]);
    const php = `$h = md5($x);\n$c = openssl_encrypt($d, "des-ede3-cbc", $k);\n$o->md5($x);\n`;
    assert.deepEqual(brief(scanCryptoText(php, "a.php")), ["1 MD5 broken", "2 3DES-CBC broken"]);
    const cs = `var h = SHA1.Create();\nvar r = RSA.Create();\n`;
    assert.deepEqual(brief(scanCryptoText(cs, "A.cs")), ["1 SHA-1 ok", "2 RSA quantum-vulnerable"]);
  });

  it("reads only the languages it has patterns for", () => {
    assert.equal(isCryptoSource("app.tsx"), true);
    assert.equal(isCryptoSource("main.go"), true);
    assert.equal(isCryptoSource("README.md"), false);
    assert.deepEqual(scanCryptoText(`createHash("md5")`, "notes.md"), []);
  });
});

describe("the size of a finite-field DH key made with generateKeyPair", () => {
  const dh = (options: string) =>
    scanCryptoText(`generateKeyPairSync("dh", { ${options} });\n`, "d.js")[0];

  it("reads primeLength and a named group", () => {
    assert.deepEqual(
      [dh("primeLength: 1024")?.algorithm, dh("primeLength: 1024")?.status],
      ["DH-1024", "broken"],
    );
    assert.equal(dh("primeLength: 2048")?.status, "under-floor");
    assert.deepEqual(
      [dh('group: "modp2"')?.algorithm, dh('group: "modp2"')?.status],
      ["DH-1024", "broken"],
    );
    assert.equal(dh('group: "modp15"')?.status, "quantum-vulnerable");
  });
});
