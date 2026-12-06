/**
 * Keys and ciphertext a repository commits, read from headers and public parts only.
 *
 * The `crypto inventory` row reads algorithm names in source code (`crypto-inventory.ts`); it
 * never saw the keys and ciphertext a repository publishes. Ciphertext in git is the kind a
 * "harvest now, decrypt later" adversary keeps: history holds it after the key is rotated
 * (kit-research `anthropic-openai-crypto-statement-vs-kit`, Innovation and Plan 3).
 *
 * Pure: bytes in, findings out. No file system, no network, no model (ADR-0001), stdlib only
 * (ADR-0002). What is read, and nothing else:
 *  - PEM public keys and certificates, through `createPublicKey` / `X509Certificate`;
 *  - the public key an OpenSSH private key stores in clear before its encrypted section, and
 *    OpenSSH public key lines (`authorized_keys`, `allowed_signers`, `*.pub`);
 *  - OpenPGP armored public keys (the algorithm byte, RSA/DSA size, the curve OID) and messages
 *    (the algorithm byte of each public-key encrypted session key packet, RFC 9580 5.1);
 *  - `age` headers: the type of each recipient stanza (age spec, C2SP `age.md`);
 *  - dotenvx `.env` files: the `DOTENV_PUBLIC_KEY` line and the count of `encrypted:` values;
 *  - kit's own memory-sync blobs (the 8-byte `KITMEM0n` magic) and `kitmem-pub-` recipients.
 * A private key is reported by its label only and never parsed: the `secrets scan` row owns it.
 * No value is printed, hashed or stored.
 *
 * Each finding has one risk:
 *  - `confidentiality`: ciphertext a Shor-breakable key opens (X25519, ECIES, RSA), or a public
 *    key ciphertext is made for. Harvest now, decrypt later.
 *  - `authenticity`: a signing key; a quantum computer could forge with it, not read anything.
 *  - `none`: passphrase-only ciphertext (scrypt, S2K) or a post-quantum algorithm.
 *  - `private`: a private key, left to the `secrets scan` row.
 *  - `unknown`: a format kit recognises with an algorithm it does not; never guessed.
 */
import { createPublicKey, X509Certificate, type KeyObject } from "node:crypto";

import { describeSshPublicKey, fromOpenSsh } from "./check-ssh-key-sizes.js";
import { KEY_FLOOR_BITS } from "./crypto-inventory.js";

export type MaterialRisk = "confidentiality" | "authenticity" | "none" | "private" | "unknown";

/** One key or ciphertext found in one file. */
export interface CryptoMaterial {
  file: string;
  line: number;
  format: "PEM" | "OpenSSH" | "OpenPGP" | "age" | "dotenvx" | "kit memory";
  what: "public key" | "certificate" | "private key" | "ciphertext";
  /** Display name, e.g. `RSA-2048`, `ECDSA P-256`, `X25519, scrypt`. */
  algorithm: string;
  risk: MaterialRisk;
  /** Values encrypted (dotenvx) or recipient stanzas (age), where counted. */
  count?: number;
  note?: string;
}

const KIT_MEMORY = /^KITMEM0([1-5])$/;
const AGE_MAGIC = "age-encryption.org/v1\n";
/** A header longer than this is not read further. */
export const HEADER_BYTES = 64 * 1024;

/** True when `head` (the first bytes of a file) starts a format read even though it is binary. */
export function isBinaryMaterial(head: Buffer): boolean {
  return (
    KIT_MEMORY.test(head.subarray(0, 8).toString("latin1")) ||
    head.subarray(0, AGE_MAGIC.length).toString("latin1") === AGE_MAGIC
  );
}

/** Cheap text pre-filter: only files with one of these markers are parsed. */
const MARKERS =
  /-----BEGIN |ssh-(?:ed25519|rsa|dss) AAAA|ecdsa-sha2-|sk-ssh-|DOTENV_|encrypted:|kitmem-pub-/;

function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  return starts;
}

function lineAt(starts: number[], index: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= index) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

// ---------------------------------------------------------------- keys by algorithm

/** An algorithm's display name, its risk and, for RSA/DSA/DH, a note under kit's floor. */
interface Described {
  algorithm: string;
  risk: MaterialRisk;
  note?: string;
}

const SIZED_KEYS: Record<string, MaterialRisk> = {
  rsa: "authenticity",
  "rsa-pss": "authenticity",
  dsa: "authenticity",
  dh: "confidentiality",
};
const NAMED_KEYS: Record<string, [string, MaterialRisk]> = {
  ed25519: ["Ed25519", "authenticity"],
  ed448: ["Ed448", "authenticity"],
  x25519: ["X25519", "confidentiality"],
  x448: ["X448", "confidentiality"],
};
const CURVES: Record<string, string> = {
  prime256v1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521",
  secp256k1: "secp256k1",
};

/** `RSA-2048` with a note when it is under kit's 3072-bit floor. */
function sized(name: string, bits: number | undefined, risk: MaterialRisk): Described {
  const algorithm = `${name}${bits ? `-${bits}` : ""}`;
  if (bits === undefined || bits >= KEY_FLOOR_BITS) return { algorithm, risk };
  const note = bits < 2048 ? "under 2048 bits" : `under kit's ${KEY_FLOOR_BITS}-bit floor`;
  return { algorithm, risk, note };
}

/** A parsed public key: its display name and risk. ML-KEM, ML-DSA and SLH-DSA are post-quantum. */
function describeKey(key: KeyObject): Described {
  const type: string = key.asymmetricKeyType ?? "unknown";
  const d = key.asymmetricKeyDetails ?? {};
  if (/^(?:ml-kem|ml-dsa|slh-dsa)/.test(type))
    return { algorithm: type.toUpperCase(), risk: "none" };
  const bySize = SIZED_KEYS[type];
  if (bySize) return sized(type.toUpperCase(), d.modulusLength, bySize);
  if (type === "ec") {
    const curve = d.namedCurve ?? "?";
    return { algorithm: `EC ${CURVES[curve] ?? curve}`, risk: "authenticity" };
  }
  const named = NAMED_KEYS[type];
  return named ? { algorithm: named[0], risk: named[1] } : { algorithm: type, risk: "unknown" };
}

// ---------------------------------------------------------------- PEM and OpenSSH

const PEM = /-----BEGIN ([A-Z0-9 ]{1,40})-----([\s\S]{0,65536}?)-----END \1-----/g;

/** The algorithm a private key's label names; the key itself is never parsed. */
function privateLabel(label: string, block: string): string {
  if (label === "OPENSSH PRIVATE KEY") {
    const pub = fromOpenSsh(block); // the public part, stored in clear
    if (pub) return `${pub.type}${pub.bits ? `-${pub.bits}` : ""}`;
    return "OpenSSH (type unread)";
  }
  const named = /^(RSA|EC|DSA) PRIVATE KEY$/.exec(label)?.[1];
  return named ?? "PKCS#8 (algorithm not read)";
}

function pemFinding(
  file: string,
  line: number,
  label: string,
  block: string,
): CryptoMaterial | null {
  const base = { file, line };
  if (/PRIVATE KEY$/.test(label) && !label.startsWith("PGP")) {
    const format = label.startsWith("OPENSSH") ? "OpenSSH" : "PEM";
    return {
      ...base,
      format,
      what: "private key",
      algorithm: privateLabel(label, block),
      risk: "private",
    };
  }
  try {
    if (label === "PUBLIC KEY" || label === "RSA PUBLIC KEY")
      return { ...base, format: "PEM", what: "public key", ...describeKey(createPublicKey(block)) };
    if (label === "CERTIFICATE")
      return {
        ...base,
        format: "PEM",
        what: "certificate",
        ...describeKey(new X509Certificate(block).publicKey),
      };
  } catch {
    return {
      ...base,
      format: "PEM",
      what: label === "CERTIFICATE" ? "certificate" : "public key",
      algorithm: "not recognised",
      risk: "unknown",
    };
  }
  return null;
}

const SSH_LINE =
  /(?:^|[\s,"'])(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[ \t]+(AAAA[A-Za-z0-9+/]{8,8192}={0,2})/g;

/** True when a blob is a run of SSH wire strings that ends exactly at its end (a real key). */
function wholeWire(blob: Buffer): boolean {
  let at = 0;
  let n = 0;
  while (at + 4 <= blob.length) {
    at += 4 + blob.readUInt32BE(at);
    n++;
  }
  return at === blob.length && n >= 2;
}

function sshLineFindings(file: string, text: string, starts: number[]): CryptoMaterial[] {
  const out: CryptoMaterial[] = [];
  for (const m of text.matchAll(SSH_LINE)) {
    const blob = Buffer.from(m[2] ?? "", "base64");
    // The blob names its own type; a line whose blob disagrees is not a key (a docs example).
    if (blob.subarray(4, 4 + (m[1] ?? "").length).toString("latin1") !== m[1]) continue;
    if (!wholeWire(blob)) continue; // cut short, as in `AAAAC3Nza…` in prose
    const info = describeSshPublicKey(blob);
    if (!info) continue;
    const bits = info.type === "RSA" || info.type === "DSA" ? info.bits : undefined;
    out.push({
      file,
      line: lineAt(starts, m.index ?? 0),
      format: "OpenSSH",
      what: "public key",
      ...sized(info.type, bits, "authenticity"),
    });
  }
  return out;
}

// ---------------------------------------------------------------- OpenPGP (RFC 9580)

/** Public-key algorithm ids, RFC 9580 9.1; 30-36 are draft-ietf-openpgp-pqc composites. */
const PGP_ALGO: Record<number, [string, MaterialRisk]> = {
  1: ["RSA", "authenticity"],
  2: ["RSA", "confidentiality"], // encrypt-only
  3: ["RSA", "authenticity"], // sign-only
  16: ["ElGamal", "confidentiality"],
  17: ["DSA", "authenticity"],
  18: ["ECDH", "confidentiality"],
  19: ["ECDSA", "authenticity"],
  22: ["EdDSA", "authenticity"],
  25: ["X25519", "confidentiality"],
  26: ["X448", "confidentiality"],
  27: ["Ed25519", "authenticity"],
  28: ["Ed448", "authenticity"],
  30: ["ML-DSA-65+Ed25519", "none"],
  31: ["ML-DSA-87+Ed448", "none"],
  35: ["ML-KEM-768+X25519", "none"],
  36: ["ML-KEM-1024+X448", "none"],
};
/** Curve OIDs (DER contents, hex) RFC 9580 9.2 lists, plus secp256k1. */
const PGP_CURVE: Record<string, string> = {
  "2a8648ce3d030107": "P-256",
  "2b81040022": "P-384",
  "2b81040023": "P-521",
  "2b2403030208010107": "brainpoolP256r1",
  "2b240303020801010b": "brainpoolP384r1",
  "2b240303020801010d": "brainpoolP512r1",
  "2b06010401da470f01": "Ed25519",
  "2b060104019755010501": "Curve25519",
  "2b8104000a": "secp256k1",
};

interface Packet {
  tag: number;
  body: Buffer;
}

/** One packet header (RFC 9580 4.2) at `at`, or null. A partial length ends the walk after it. */
function pgpHeader(
  buf: Buffer,
  at: number,
): { tag: number; hdr: number; len: number; last: boolean } | null {
  const b = buf[at] ?? 0;
  if (!(b & 0x80) || at + 2 > buf.length) return null;
  if (!(b & 0x40)) {
    const sizes = [1, 2, 4];
    const lt = b & 3;
    const size = sizes[lt];
    if (size === undefined)
      return { tag: (b >> 2) & 0xf, hdr: 1, len: buf.length - at - 1, last: true };
    if (at + 1 + size > buf.length) return null;
    return { tag: (b >> 2) & 0xf, hdr: 1 + size, len: buf.readUIntBE(at + 1, size), last: false };
  }
  const o = buf[at + 1] ?? 0;
  if (o < 192) return { tag: b & 0x3f, hdr: 2, len: o, last: false };
  if (o < 224)
    return { tag: b & 0x3f, hdr: 3, len: ((o - 192) << 8) + (buf[at + 2] ?? 0) + 192, last: false };
  if (o === 255)
    return at + 6 > buf.length
      ? null
      : { tag: b & 0x3f, hdr: 6, len: buf.readUInt32BE(at + 2), last: false };
  return { tag: b & 0x3f, hdr: 2, len: 1 << (o & 0x1f), last: true };
}

function pgpPackets(buf: Buffer, max = 64): Packet[] {
  const out: Packet[] = [];
  for (let at = 0; at < buf.length && out.length < max;) {
    const h = pgpHeader(buf, at);
    if (!h) break;
    out.push({ tag: h.tag, body: buf.subarray(at + h.hdr, at + h.hdr + h.len) });
    if (h.last) break;
    at += h.hdr + h.len;
  }
  return out;
}

/** Where the algorithm byte sits in a public key packet of each version (RFC 9580 5.5.2). */
const PGP_ALGO_AT: Record<number, number> = { 3: 7, 4: 5, 5: 5, 6: 5 };
const PGP_SIZED = new Set([1, 2, 3, 16, 17]);
const PGP_CURVED = new Set([18, 19, 22]);

/** The algorithm of a public key or subkey packet, with size or curve. */
function pgpKeyAlgo(body: Buffer): Described | null {
  const version = body[0] ?? 0;
  const at = PGP_ALGO_AT[version];
  if (at === undefined || at >= body.length) return null;
  const id = body[at] ?? 0;
  const known = PGP_ALGO[id];
  if (!known) return { algorithm: `algorithm ${id}`, risk: "unknown" };
  // v5 and v6 put a four-octet length of the key material before it.
  return pgpKeyFields(body, at + 1 + (version >= 5 ? 4 : 0), id, known);
}

function pgpKeyFields(body: Buffer, at: number, id: number, known: [string, MaterialRisk]) {
  const [name, risk] = known;
  if (PGP_SIZED.has(id)) {
    // The first MPI (RSA n, ElGamal or DSA p) starts with its length in bits.
    return sized(name, at + 2 <= body.length ? body.readUInt16BE(at) : undefined, risk);
  }
  if (!PGP_CURVED.has(id)) return { algorithm: name, risk };
  const oid = body.subarray(at + 1, at + 1 + (body[at] ?? 0)).toString("hex");
  return { algorithm: `${name} ${PGP_CURVE[oid] ?? `curve ${oid}`}`, risk };
}

/** The algorithm of a public-key encrypted session key packet (RFC 9580 5.1). */
function pkeskAlgo(body: Buffer): number | undefined {
  if (body[0] === 3) return body[9];
  if (body[0] === 6) return body[2 + (body[1] ?? 0)];
  return undefined;
}

function armorBytes(block: string): Buffer {
  const lines = block
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !/^[\w-]+: /.test(l) && !/^=[A-Za-z0-9+/]{4}$/.test(l));
  return Buffer.from(lines.join("").slice(0, HEADER_BYTES * 2), "base64");
}

function pgpMessage(file: string, line: number, bytes: Buffer): CryptoMaterial {
  const algos: string[] = [];
  const risks = new Set<MaterialRisk>();
  for (const p of pgpPackets(bytes)) {
    if (p.tag === 3) {
      algos.push("passphrase (S2K)");
      risks.add("none");
    } else if (p.tag === 1) {
      const known = PGP_ALGO[pkeskAlgo(p.body) ?? -1];
      algos.push(known?.[0] ?? "not recognised");
      risks.add(known ? (known[1] === "none" ? "none" : "confidentiality") : "unknown");
    }
  }
  return {
    file,
    line,
    format: "OpenPGP",
    what: "ciphertext",
    algorithm: [...new Set(algos)].join(", ") || "not recognised",
    risk: worst(risks),
    count: algos.length,
  };
}

function pgpFindings(file: string, line: number, label: string, block: string): CryptoMaterial[] {
  if (label === "PGP PRIVATE KEY BLOCK")
    return [
      {
        file,
        line,
        format: "OpenPGP",
        what: "private key",
        algorithm: "OpenPGP (not read)",
        risk: "private",
      },
    ];
  if (label === "PGP MESSAGE") return [pgpMessage(file, line, armorBytes(block))];
  if (label !== "PGP PUBLIC KEY BLOCK") return [];
  const keys = pgpPackets(armorBytes(block)).filter((p) => p.tag === 6 || p.tag === 14);
  return keys.map((p) => {
    const a = pgpKeyAlgo(p.body) ?? { algorithm: "not recognised", risk: "unknown" as const };
    const sub = p.tag === 14 ? " subkey" : "";
    return {
      file,
      line,
      format: "OpenPGP",
      what: "public key",
      algorithm: `${a.algorithm}${sub}`,
      risk: a.risk,
      ...(a.note ? { note: a.note } : {}),
    };
  });
}

// ---------------------------------------------------------------- age, kit memory, dotenvx

/**
 * Stanza types the age spec (C2SP `age.md`, read 2026-12-06) defines natively, plus the SSH types
 * the reference `age` tool writes for `ssh-ed25519` (X25519 under the SSH key) and `ssh-rsa`
 * (RSA-OAEP) recipients. `mlkem768x25519` (X-Wing) and `mlkem768p256tag` are the spec's hybrid
 * post-quantum types.
 */
const AGE_STANZAS: Record<string, [string, MaterialRisk]> = {
  X25519: ["X25519", "confidentiality"],
  p256tag: ["p256tag (P-256)", "confidentiality"],
  "ssh-ed25519": ["ssh-ed25519 (X25519)", "confidentiality"],
  "ssh-rsa": ["ssh-rsa (RSA-OAEP)", "confidentiality"],
  scrypt: ["scrypt (passphrase)", "none"],
};

/**
 * What one stanza type means. Any other type that names ML-KEM is taken as a post-quantum hybrid;
 * the rest (plugins) are not recognised. `*-grease` stanzas, which the reference tool adds, carry
 * no recipient and are skipped.
 */
function ageStanza(type: string): [string, MaterialRisk] | null {
  if (/-grease$/.test(type)) return null;
  const known = AGE_STANZAS[type];
  if (known) return known;
  if (/ml-?kem/i.test(type)) return [`${type} (post-quantum hybrid)`, "none"];
  return [`${type} (not recognised)`, "unknown"];
}

/** Any classical stanza opens the file, so one is enough to expose it; unknown beats safe. */
function worst(risks: Set<MaterialRisk>): MaterialRisk {
  for (const r of ["confidentiality", "authenticity", "unknown", "none"] as const)
    if (risks.has(r)) return r;
  return "unknown";
}

/** The recipient stanzas of an age header (`-> TYPE args` lines up to `---`). */
export function ageFinding(file: string, line: number, header: string): CryptoMaterial {
  const types: string[] = [];
  const risks = new Set<MaterialRisk>();
  for (const l of header.split("\n").slice(1)) {
    if (l.startsWith("---")) break;
    if (!l.startsWith("-> ")) continue;
    const got = ageStanza(l.slice(3).split(" ")[0] ?? "");
    if (!got) continue;
    types.push(got[0]);
    risks.add(got[1]);
  }
  return {
    file,
    line,
    format: "age",
    what: "ciphertext",
    algorithm: [...new Set(types)].join(", ") || "no recipient stanza",
    risk: worst(risks),
    count: types.length,
  };
}

function kitMemoryBlob(file: string, version: string): CryptoMaterial {
  const recipient = version === "3" || version === "5";
  return {
    file,
    line: 1,
    format: "kit memory",
    what: "ciphertext",
    algorithm: recipient ? "X25519 + AES-256-GCM" : "scrypt + AES-256-GCM (passphrase)",
    risk: recipient ? "confidentiality" : "none",
    note: `KITMEM0${version}`,
  };
}

const ENV_LINE = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.]*)[ \t]*=[ \t]*["']?(.*?)["']?[ \t]*$/;

/**
 * A dotenvx file: `DOTENV_PUBLIC_KEY[_ENV]` (a compressed secp256k1 point) and values that start
 * `encrypted:` (ECIES on secp256k1 with AES-256-GCM, dotenvx README). A `DOTENV_PRIVATE_KEY` with
 * a value is a private key, named and not read.
 */
function dotenvxFindings(file: string, text: string): CryptoMaterial[] {
  let encrypted = 0;
  let firstEncrypted = -1;
  let publicLine = -1;
  const out: CryptoMaterial[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = ENV_LINE.exec(lines[i] ?? "");
    if (!m) continue;
    const [, key = "", value = ""] = m;
    if (/^DOTENV_PUBLIC_KEY/.test(key) && /^0[23][0-9a-f]{64}$/i.test(value)) publicLine = i + 1;
    else if (/^DOTENV_PRIVATE_KEY/.test(key) && value)
      out.push({
        file,
        line: i + 1,
        format: "dotenvx",
        what: "private key",
        algorithm: "secp256k1",
        risk: "private",
      });
    else if (value.startsWith("encrypted:")) {
      encrypted++;
      if (firstEncrypted < 0) firstEncrypted = i + 1;
    }
  }
  if (encrypted > 0)
    out.push({
      file,
      line: publicLine > 0 ? publicLine : firstEncrypted,
      format: "dotenvx",
      what: "ciphertext",
      algorithm: "ECIES secp256k1",
      risk: "confidentiality",
      count: encrypted,
    });
  else if (publicLine > 0)
    out.push({
      file,
      line: publicLine,
      format: "dotenvx",
      what: "public key",
      algorithm: "secp256k1",
      risk: "confidentiality",
    });
  return out;
}

const KITMEM_PUB = /kitmem-pub-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g;

// ---------------------------------------------------------------- one file

/** Every key and ciphertext in one file's bytes. `file` is the path shown in findings. */
export function scanCryptoMaterial(bytes: Buffer, file: string): CryptoMaterial[] {
  const memory = KIT_MEMORY.exec(bytes.subarray(0, 8).toString("latin1"));
  if (memory) return [kitMemoryBlob(file, memory[1] ?? "")];
  const head = bytes.subarray(0, HEADER_BYTES).toString("latin1");
  if (head.startsWith(AGE_MAGIC)) return [ageFinding(file, 1, head)];
  const text = bytes.toString("utf8");
  if (!MARKERS.test(text)) return [];
  const starts = lineStarts(text);
  const out: CryptoMaterial[] = [];
  for (const m of text.matchAll(PEM)) {
    const label = m[1] ?? "";
    const block = m[0];
    const line = lineAt(starts, m.index ?? 0);
    if (label === "AGE ENCRYPTED FILE") {
      out.push(
        ageFinding(
          file,
          line,
          armorBytes(m[2] ?? "")
            .subarray(0, HEADER_BYTES)
            .toString("latin1"),
        ),
      );
    } else if (label.startsWith("PGP ")) out.push(...pgpFindings(file, line, label, m[2] ?? ""));
    else {
      const found = pemFinding(file, line, label, block);
      if (found) out.push(found);
    }
  }
  out.push(...sshLineFindings(file, text, starts));
  out.push(...dotenvxFindings(file, text));
  for (const m of text.matchAll(KITMEM_PUB))
    out.push({
      file,
      line: lineAt(starts, m.index ?? 0),
      format: "kit memory",
      what: "public key",
      algorithm: "X25519 (memory-sync recipient)",
      risk: "confidentiality",
    });
  return out.sort((a, b) => a.line - b.line);
}
