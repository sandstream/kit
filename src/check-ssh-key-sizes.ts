/**
 * The type and size of each private key in `~/.ssh`, with a warning on RSA under 3072 bits and on DSA.
 *
 * `plaintext credentials in the home directory` says which keys have no passphrase, but kit never
 * read a key's type or size: a 1024-bit RSA key and an Ed25519 key were listed the same way
 * (kit-research `rsa-2048-ai-lab-rumor-vs-kit`). RSA-896 was factored in 2026 with a GPU fleet,
 * which puts RSA-1024 within reach of anyone with that fleet; the owner set 3072 bits, NSA's
 * stopgap minimum, as kit's floor (2026-12-02). This row is a warning, not a failure: replacing a
 * key also means replacing it on every server and forge that trusts it.
 *
 * DSA warns at any size. An SSH DSA key has 1024 bits, which the `crypto inventory` row already calls
 * broken, and this row passed it. NIST disallows DSA for signing, and the US agencies' statement of
 * 2026-12-30 puts it among the algorithms to mitigate at once. NIST's table of the same day
 * (`csrc.nist.gov/projects/crypto-transitions/timelines`, read 2027-01-01) allows no new Ed25519
 * signature after 2027, so the advice names P-384 and RSA. An Ed25519 key in use is not flagged.
 * kit-research `oncd-nsa-cisa-ai-crypto-statement-vs-kit`.
 *
 * Every key is read, with or without a passphrase. The type and size come from public parts only:
 * the public key an OpenSSH key file stores in clear before its encrypted section, the public key
 * node derives from an unencrypted PEM key, or the `<name>.pub` beside an encrypted PEM key. No value
 * is printed, hashed or stored. No network.
 */
import { createPublicKey } from "node:crypto";
import { join } from "node:path";

import type { SecurityCheckResult } from "./security-types.js";
import { readSmall, sshKeyFileNames } from "./check-plaintext-credentials.js";

const NAME = "SSH key types and sizes in the home directory";
/** The smallest RSA key kit does not warn on: NSA's stopgap minimum (owner, 2026-12-02). */
const RSA_MIN_BITS = 3072;

export interface SshKeyInfo {
  shown: string;
  /** `RSA`, `Ed25519`, `ECDSA`, `DSA`, a security-key type, or `unknown`. */
  type: string;
  bits?: number;
}

/** A length-prefixed string of the SSH wire format (RFC 4251 section 5), or null past the end. */
function wire(buf: Buffer, at: number): { value: Buffer; next: number } | null {
  if (at + 4 > buf.length) return null;
  const len = buf.readUInt32BE(at);
  if (at + 4 + len > buf.length) return null;
  return { value: buf.subarray(at + 4, at + 4 + len), next: at + 4 + len };
}

/** Bits in an mpint: its length without leading zero bytes, less the top byte's leading zeros. */
function mpintBits(n: Buffer): number {
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  if (i === n.length) return 0;
  return (n.length - i - 1) * 8 + (32 - Math.clz32(n[i]!));
}

const FIXED: Record<string, Omit<SshKeyInfo, "shown">> = {
  "ssh-ed25519": { type: "Ed25519" },
  "sk-ssh-ed25519@openssh.com": { type: "Ed25519-SK" },
  "ecdsa-sha2-nistp256": { type: "ECDSA", bits: 256 },
  "ecdsa-sha2-nistp384": { type: "ECDSA", bits: 384 },
  "ecdsa-sha2-nistp521": { type: "ECDSA", bits: 521 },
  "sk-ecdsa-sha2-nistp256@openssh.com": { type: "ECDSA-SK", bits: 256 },
};

/** Type and size from an SSH public key blob (RFC 4253 section 6.6). Pure. */
export function describeSshPublicKey(blob: Buffer): Omit<SshKeyInfo, "shown"> | null {
  const name = wire(blob, 0);
  if (!name) return null;
  const type = name.value.toString("latin1");
  if (FIXED[type]) return FIXED[type];
  if (type === "ssh-rsa") {
    const n = wire(blob, wire(blob, name.next)?.next ?? blob.length); // e, then n
    return n ? { type: "RSA", bits: mpintBits(n.value) } : null;
  }
  if (type === "ssh-dss") {
    const p = wire(blob, name.next);
    return p ? { type: "DSA", bits: mpintBits(p.value) } : null;
  }
  return /^[\x21-\x7e]{1,64}$/.test(type) ? { type } : null;
}

// The PEM markers are assembled from parts so that this file does not itself look like a key to a
// secret scanner, as in check-plaintext-credentials.ts.
const MARK = (edge: string, kind: string) => `-----${edge} ${kind}PRIVATE ${"KEY"}-----`;
const OPENSSH = new RegExp(`${MARK("BEGIN", "OPENSSH ")}([\\s\\S]*?)${MARK("END", "OPENSSH ")}`);

/** The public key an OpenSSH private key file stores in clear, passphrase or not. */
export function fromOpenSsh(text: string): Omit<SshKeyInfo, "shown"> | null {
  const m = text.match(OPENSSH);
  if (!m) return null;
  const raw = Buffer.from(m[1]!.replace(/\s+/g, ""), "base64");
  if (raw.subarray(0, 15).toString("latin1") !== "openssh-key-v1\0") return null;
  let at = 15;
  for (let i = 0; i < 3; i++) at = wire(raw, at)?.next ?? raw.length; // cipher, kdf, kdf options
  const pub = wire(raw, at + 4); // after the key count
  return pub ? describeSshPublicKey(pub.value) : null;
}

const NODE_TYPES: Record<string, string> = {
  rsa: "RSA",
  ec: "ECDSA",
  ed25519: "Ed25519",
  dsa: "DSA",
};
const CURVE_BITS: Record<string, number> = { prime256v1: 256, secp384r1: 384, secp521r1: 521 };

/** An unencrypted PEM key (PKCS#1, SEC1, PKCS#8): node derives its public key. */
function fromPem(text: string): Omit<SshKeyInfo, "shown"> | null {
  try {
    const key = createPublicKey(text);
    const d = key.asymmetricKeyDetails ?? {};
    const type = NODE_TYPES[key.asymmetricKeyType ?? ""] ?? key.asymmetricKeyType ?? "unknown";
    const bits = d.modulusLength ?? CURVE_BITS[d.namedCurve ?? ""];
    return bits ? { type, bits } : { type };
  } catch {
    return null; // encrypted, or not a key node reads
  }
}

/** An `ssh-rsa AAAA… comment` line. */
function fromPubLine(text: string): Omit<SshKeyInfo, "shown"> | null {
  const b64 = text.trim().split(/\s+/)[1];
  return b64 ? describeSshPublicKey(Buffer.from(b64, "base64")) : null;
}

const PRIVATE_KEY = new RegExp(MARK("BEGIN", "[A-Z0-9 ]*"));

/** Every private key directly in `~/.ssh`, with its type and size where a public part says it. */
export function findSshKeys(home: string): SshKeyInfo[] {
  const found: SshKeyInfo[] = [];
  for (const name of sshKeyFileNames(home)) {
    const file = readSmall(join(home, ".ssh", name), true);
    if (!file || !PRIVATE_KEY.test(file.text)) continue;
    const pub = () => readSmall(join(home, ".ssh", `${name}.pub`), true);
    const info =
      fromOpenSsh(file.text) ?? fromPem(file.text) ?? fromPubLine(pub()?.text ?? "") ?? null;
    found.push({ shown: `~/.ssh/${name}`, ...(info ?? { type: "unknown" }) });
  }
  return found;
}

const label = (k: SshKeyInfo) =>
  k.type === "unknown"
    ? `${k.shown} (type unknown: encrypted, no .pub beside it)`
    : `${k.shown} (${k.type}${k.bits ? ` ${k.bits}` : ""})`;

/** The verdict for a set of keys. Pure. */
export function judgeSshKeys(keys: SshKeyInfo[]): SecurityCheckResult[] {
  const base = { category: "exposure", name: NAME } as const;
  if (keys.length === 0) {
    return [{ ...base, status: "pass", detail: "no private key in ~/.ssh" }];
  }
  const shown = keys.slice(0, 8).map(label).join("; ");
  const detail = `${keys.length} private key(s): ${shown}${keys.length > 8 ? ` and ${keys.length - 8} more` : ""}`;
  const weak = keys.filter((k) => k.type === "RSA" && (k.bits ?? 0) < RSA_MIN_BITS);
  const dsa = keys.filter((k) => k.type === "DSA");
  if (weak.length + dsa.length === 0) return [{ ...base, status: "pass", detail }];
  const found = [
    ...(weak.length
      ? [
          `${weak.length} RSA key(s) under the ${RSA_MIN_BITS}-bit floor: ${weak.map(label).join("; ")}`,
        ]
      : []),
    ...(dsa.length
      ? [`${dsa.length} DSA key(s), which NIST disallows for signing: ${dsa.map(label).join("; ")}`]
      : []),
  ];
  return [
    {
      ...base,
      status: "warn",
      severity: "medium",
      hasFindings: true,
      detail: `${found.join(". ")}. ${detail}`,
      suggestion: `Make a new key (\`ssh-keygen -t ecdsa -b 384\`, or \`-t rsa -b ${RSA_MIN_BITS}\` or larger; NIST allows no new Ed25519 signature after 2027), add it where the old one is trusted (servers' authorized_keys, GitHub, deploy keys), then remove the old one there and here`,
    },
  ];
}

/** The row for this machine. Never throws. */
export function checkSshKeySizes(home: string): SecurityCheckResult[] {
  try {
    return judgeSshKeys(findSshKeys(home));
  } catch {
    return [];
  }
}
