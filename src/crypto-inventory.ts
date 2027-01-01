/**
 * The cryptography a project's source names, read from literal algorithm arguments.
 *
 * Pure: text in, uses out. No file system, no network, no model (ADR-0001), stdlib only
 * (ADR-0002). A use is one call or import that names an algorithm as a literal, such as
 * `createHash("md5")`, `hashlib.sha1(`, `"crypto/des"`, `Cipher.getInstance("DES/CBC/…")`,
 * with its line. Algorithms passed in a variable, chosen by a key object (`crypto.sign(null, …)`)
 * or hidden in a library's own code are not seen. Comment lines are skipped.
 *
 * Each use is classified once (kit-research `oncd-nsa-cisa-ai-crypto-statement-vs-kit`):
 *  - `broken`: MD2/MD4/MD5, SHA-1 or MD5 in a signature, DES, 3DES, RC2, RC4, and RSA, DSA or
 *    finite-field DH keys under 2048 bits;
 *  - `under-floor`: RSA, DSA or finite-field DH keys of 2048 to 3071 bits, under kit's 3072-bit
 *    floor (the owner's decision of 2026-12-02, after NSA's RSA-3072 stopgap for National Security
 *    Systems, known from secondary sources); also quantum-vulnerable;
 *  - `quantum-vulnerable`: RSA, DSA, DH, ECDSA/ECDH and other elliptic curves, Ed25519/Ed448,
 *    X25519/X448, and any signature. NIST's table of 2026-12-30 allows no new signature or key with
 *    P-224, P-256 or Ed25519 after 2027, and deprecates RSA, P-384, P-521 and Ed448 after 2028;
 *  - `ok`: everything else that was recognised (SHA-2, SHA-3, AES, ChaCha20, HMAC-SHA-1, …), and
 *    the post-quantum ML-KEM, ML-DSA and SLH-DSA, so a project that has begun to move shows it.
 */

export type CryptoStatus = "broken" | "under-floor" | "quantum-vulnerable" | "ok";

/** kit's minimum RSA, DSA and finite-field DH size: the floor the owner set on 2026-12-02 for cosign keys and the SSH row too. */
export const KEY_FLOOR_BITS = 3072;
/** The CycloneDX 1.6 `cryptoProperties.algorithmProperties.primitive` values kit can tell apart. */
export type CryptoPrimitive =
  | "hash"
  | "mac"
  | "block-cipher"
  | "stream-cipher"
  | "ae"
  | "signature"
  | "pke"
  | "key-agree"
  | "kem"
  | "kdf"
  | "other";

/** One algorithm named at one place in the source. */
export interface CryptoUse {
  file: string;
  line: number;
  /** The call or import that named it, e.g. `createHash`. */
  api: string;
  /** Display name, e.g. `MD5`, `3DES`, `RSA-1024`, `SHA-1 signature`. */
  algorithm: string;
  family: string;
  primitive: CryptoPrimitive;
  mode?: string;
  keySize?: number;
  curve?: string;
  status: CryptoStatus;
  reason?: string;
}

/** How a pattern's captured name is read. */
type Kind = "hash" | "mac" | "cipher" | "keygen" | "keyagree" | "sign" | "kdf" | "curve" | "name";

interface Pattern {
  ext: RegExp;
  re: RegExp;
  api: string;
  kind: Kind;
  /** The captured text holds several names separated by commas (`from Crypto.Cipher import A, B`). */
  multi?: true;
  /** A key size in the text that follows the match, e.g. `modulusLength: 1024`. */
  size?: RegExp;
  /** A curve name in the text that follows the match, e.g. `namedCurve: "P-256"`. */
  curveAfter?: RegExp;
  /** A Diffie-Hellman group name in the text that follows, e.g. `group: "modp14"`. */
  groupAfter?: RegExp;
  /** The captured name is a hash digest anywhere in the text that follows (pbkdf2). */
  digestAfter?: true;
  /** A fixed name when the pattern captures none. */
  fixed?: string;
}

const JS = /\.(?:[cm]?[jt]sx?)$/i;
const PY = /\.py$/i;
const GO = /\.go$/i;
const JVM = /\.(?:java|kt|kts|scala|groovy)$/i;
const RB = /\.rb$/i;
const PHP = /\.php$/i;
const CS = /\.cs$/i;
const Q = "['\"`]";
const NAME = `${Q}([\\w.\\/-]+)${Q}`;

const p = (ext: RegExp, src: string, api: string, kind: Kind, extra: Partial<Pattern> = {}) => ({
  ext,
  re: new RegExp(src, "g"),
  api,
  kind,
  ...extra,
});

const JS_PATTERNS: Pattern[] = [
  p(JS, `\\bcreateHash\\(\\s*${NAME}`, "createHash", "hash"),
  p(JS, `\\bcreateHmac\\(\\s*${NAME}`, "createHmac", "mac"),
  p(
    JS,
    `\\bcreate(?:Cipher|Decipher)(?:iv)?\\(\\s*${NAME}`,
    "createCipheriv/createDecipheriv",
    "cipher",
  ),
  p(JS, `\\bgenerateKeyPair(?:Sync)?\\(\\s*${NAME}`, "generateKeyPair", "keygen", {
    size: /(?:modulusLength|primeLength)\s*:\s*(\d+)/,
    curveAfter: /namedCurve\s*:\s*['"`]([\w-]+)['"`]/,
    groupAfter: /\bgroup(?:Name)?\s*:\s*['"`](modp\d+)['"`]/,
  }),
  p(JS, `\\bcreateECDH\\(\\s*${NAME}`, "createECDH", "keyagree"),
  p(JS, `\\bcreate(?:Sign|Verify)\\(\\s*${NAME}`, "createSign/createVerify", "sign"),
  p(JS, `\\bhkdf(?:Sync)?\\(\\s*${NAME}`, "hkdf", "kdf"),
  p(JS, `\\bpbkdf2(?:Sync)?\\(`, "pbkdf2", "kdf", { digestAfter: true }),
  p(JS, `\\bcreateDiffieHellman\\((\\s*)`, "createDiffieHellman", "keyagree", {
    fixed: "dh",
    size: /^\s*(\d+)/,
  }),
  p(
    JS,
    `\\b(?:getDiffieHellman|createDiffieHellmanGroup)\\(\\s*${NAME}`,
    "getDiffieHellman",
    "keyagree",
  ),
  p(JS, `\\bsubtle\\.digest\\(\\s*${NAME}`, "subtle.digest", "hash"),
  p(
    JS,
    `\\bname\\s*:\\s*${Q}(RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519|ML-KEM-\\d+|ML-DSA-\\d+)${Q}`,
    "WebCrypto",
    "keygen",
    { size: /modulusLength\s*:\s*(\d+)/, curveAfter: /namedCurve\s*:\s*['"`]([\w-]+)['"`]/ },
  ),
];

const PY_HASH = "md5|sha1|sha224|sha256|sha384|sha512|sha3_\\d+|blake2[bs]|shake_\\d+";
const PY_PATTERNS: Pattern[] = [
  p(PY, `\\bhashlib\\.(${PY_HASH})\\b`, "hashlib", "hash"),
  p(PY, `\\bhashlib\\.new\\(\\s*${NAME}`, "hashlib.new", "hash"),
  p(PY, `\\b(?:Crypto|Cryptodome)\\.(?:Cipher|Hash|PublicKey)\\.(\\w+)`, "pycryptodome", "name"),
  p(
    PY,
    `\\bfrom[ \\t]+(?:Crypto|Cryptodome)\\.(?:Cipher|Hash|PublicKey)[ \\t]+import[ \\t]+([\\w, \\t]+)`,
    "pycryptodome",
    "name",
    { multi: true },
  ),
  p(PY, `\\bRSA\\.generate\\((\\s*)`, "RSA.generate", "keygen", {
    fixed: "rsa",
    size: /^\s*(\d+)/,
  }),
  p(PY, `\\b(rsa|dsa)\\.generate_private_key\\(`, "generate_private_key", "keygen", {
    size: /key_size\s*=\s*(\d+)/,
  }),
  p(PY, `\\bec\\.(SECP\\d+[RK]1|BrainpoolP\\d+R1)\\(`, "cryptography.ec", "curve"),
  p(PY, `\\b(X25519|Ed25519|X448|Ed448)PrivateKey\\b`, "cryptography", "name"),
  p(
    PY,
    `\\balgorithms\\.(TripleDES|ARC4|Blowfish|AES|ChaCha20|CAST5|IDEA|SEED|Camellia)\\(`,
    "algorithms",
    "cipher",
  ),
  p(
    PY,
    `\\bhashes\\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\\d+|BLAKE2[bs])\\(`,
    "hashes",
    "hash",
  ),
];

// The last path segment of a standard or x/crypto package import names the algorithm.
const GO_PKG =
  "md5|sha1|sha256|sha512|des|rc4|aes|rsa|ecdsa|ecdh|ed25519|dsa|curve25519|md4|blowfish|chacha20poly1305|sha3|ripemd160|mlkem";
const GO_PATTERNS: Pattern[] = [
  p(GO, `"(?:golang\\.org\\/x\\/)?crypto\\/(${GO_PKG})"`, "import", "name"),
  p(GO, `\\brsa\\.GenerateKey\\([^,()]+,(\\s*)`, "rsa.GenerateKey", "keygen", {
    fixed: "rsa",
    size: /^\s*(\d+)/,
  }),
  p(GO, `\\b(?:elliptic|ecdh)\\.(P224|P256|P384|P521|X25519)\\(\\)`, "curve", "curve"),
];

const JVM_PATTERNS: Pattern[] = [
  p(JVM, `\\bMessageDigest\\.getInstance\\(\\s*${NAME}`, "MessageDigest", "hash"),
  p(JVM, `\\bMac\\.getInstance\\(\\s*${NAME}`, "Mac", "mac"),
  p(JVM, `\\bCipher\\.getInstance\\(\\s*${NAME}`, "Cipher", "cipher"),
  p(JVM, `\\bKeyGenerator\\.getInstance\\(\\s*${NAME}`, "KeyGenerator", "cipher"),
  p(JVM, `\\bKeyPairGenerator\\.getInstance\\(\\s*${NAME}`, "KeyPairGenerator", "keygen", {
    size: /\.initialize\(\s*(\d+)/,
  }),
  p(JVM, `\\bSignature\\.getInstance\\(\\s*${NAME}`, "Signature", "sign"),
  p(JVM, `\\bKeyAgreement\\.getInstance\\(\\s*${NAME}`, "KeyAgreement", "keyagree"),
  p(JVM, `\\bnew\\s+ECGenParameterSpec\\(\\s*${NAME}`, "ECGenParameterSpec", "curve"),
];

const OTHER_PATTERNS: Pattern[] = [
  p(RB, `\\bDigest::(MD5|SHA1|SHA256|SHA384|SHA512|RMD160)\\b`, "Digest", "hash"),
  p(RB, `\\bOpenSSL::Cipher(?:::Cipher)?\\.new\\(\\s*${NAME}`, "OpenSSL::Cipher", "cipher"),
  p(RB, `\\bOpenSSL::PKey::RSA\\.(?:new|generate)\\((\\s*)`, "OpenSSL::PKey::RSA", "keygen", {
    fixed: "rsa",
    size: /^\s*(\d+)/,
  }),
  p(PHP, `(?<![>$\\w])(md5|sha1)\\s*\\(`, "php", "hash"),
  p(PHP, `\\bhash\\(\\s*${NAME}`, "hash", "hash"),
  p(PHP, `\\bhash_hmac\\(\\s*${NAME}`, "hash_hmac", "mac"),
  p(PHP, `\\bopenssl_(?:encrypt|decrypt)\\([^,]*,\\s*${NAME}`, "openssl_encrypt", "cipher"),
  p(
    CS,
    `\\b(MD5|SHA1|SHA256|SHA384|SHA512|DES|TripleDES|RC2|Aes|RSA|DSA|ECDsa|ECDiffieHellman)(?:CryptoServiceProvider|Managed|Cng)?(?:\\.Create\\(|\\s*\\()`,
    ".NET",
    "name",
  ),
];

const PATTERNS: Pattern[] = [
  ...JS_PATTERNS,
  ...PY_PATTERNS,
  ...GO_PATTERNS,
  ...JVM_PATTERNS,
  ...OTHER_PATTERNS,
];

/** True for a file name some pattern reads. */
export function isCryptoSource(name: string): boolean {
  return [JS, PY, GO, JVM, RB, PHP, CS].some((ext) => ext.test(name));
}

// Ordered: the first match names the family. Tested against the lower-cased name.
const FAMILIES: [RegExp, string][] = [
  [/^ml-?kem/, "ml-kem"], // before `dsa` and `shake`, which the names of these hold
  [/^ml-?dsa/, "ml-dsa"],
  [/^slh-?dsa/, "slh-dsa"],
  [/md2/, "md2"],
  [/md4/, "md4"],
  [/md5/, "md5"],
  [/sha-?1(?!\d)/, "sha1"],
  [/^sha$/, "sha1"],
  [/sha-?3|shake/, "sha3"],
  [/sha-?(?:224|256|384|512)/, "sha2"],
  [/blake2/, "blake2"],
  [/ripemd|rmd160/, "ripemd160"],
  [/^(?:des-?ede|3des|des3|tripledes|desede)/, "3des"],
  [/^desx?(?:$|[-/_]|cbc|ecb)/, "des"],
  [/^(?:a?rc4|arcfour)/, "rc4"],
  [/^a?rc2/, "rc2"],
  [/^(?:bf|blowfish)/, "blowfish"],
  [/^aes/, "aes"],
  [/chacha20/, "chacha20"],
  [/^(?:cast|idea|seed|sm4)/, "other-cipher"],
  [/camellia/, "other-cipher"],
  [/ed25519/, "ed25519"],
  [/ed448/, "ed448"],
  [/x25519|curve25519/, "x25519"],
  [/x448/, "x448"],
  [/^ecdsa/, "ecdsa"],
  [/withecdsa/, "ecdsa"],
  [/^(?:ecdh|ecdiffiehellman)/, "ecdh"],
  [/^rsa/, "rsa"],
  [/withrsa|pkcs1_oaep|pkcs1_v1_5/, "rsa"],
  [/^dsa/, "dsa"],
  [/withdsa/, "dsa"],
  [/^(?:dh|diffiehellman|modp\d+)$/, "dh"],
  [/^(?:ec|ecc|p-?\d{3})$/, "ecc"],
  [/prime\d+v\d|secp\d+[rk]1|brainpool/, "ecc"],
  [/hkdf/, "hkdf"],
];

const LABEL: Record<string, string> = {
  md2: "MD2",
  md4: "MD4",
  md5: "MD5",
  sha1: "SHA-1",
  sha3: "SHA-3",
  sha2: "SHA-2",
  blake2: "BLAKE2",
  ripemd160: "RIPEMD-160",
  "3des": "3DES",
  des: "DES",
  rc4: "RC4",
  rc2: "RC2",
  blowfish: "Blowfish",
  aes: "AES",
  chacha20: "ChaCha20",
  "other-cipher": "cipher",
  ed25519: "Ed25519",
  ed448: "Ed448",
  x25519: "X25519",
  x448: "X448",
  ecdsa: "ECDSA",
  ecdh: "ECDH",
  rsa: "RSA",
  dsa: "DSA",
  dh: "DH",
  ecc: "EC",
  hkdf: "HKDF",
  "ml-kem": "ML-KEM",
  "ml-dsa": "ML-DSA",
  "slh-dsa": "SLH-DSA",
};

const BROKEN: Record<string, string> = {
  md2: "MD2 is broken",
  md4: "MD4 is broken",
  md5: "MD5 collisions are practical",
  des: "DES has a 56-bit key",
  "3des": "3DES has a 64-bit block (Sweet32); NIST disallowed it after 2023",
  rc4: "RC4 keystream is biased (RFC 7465)",
  rc2: "RC2 is broken",
};
const WEAK_SIG_HASH = new Set(["md2", "md4", "md5", "sha1"]);
const QUANTUM = new Set([
  "rsa",
  "dsa",
  "dh",
  "ecdsa",
  "ecdh",
  "ecc",
  "ed25519",
  "ed448",
  "x25519",
  "x448",
  "signature",
]);
const SIZED = new Set(["rsa", "dsa", "dh"]);

/** True when a large quantum computer breaks the use's family, whatever its size (RSA-1024 too). */
export function isQuantumVulnerable(use: Pick<CryptoUse, "family">): boolean {
  return QUANTUM.has(use.family);
}
/** Bits of the RFC 2409/3526 groups `getDiffieHellman` names. */
const MODP_BITS: Record<string, number> = {
  modp1: 768,
  modp2: 1024,
  modp5: 1536,
  modp14: 2048,
  modp15: 3072,
  modp16: 4096,
  modp17: 6144,
  modp18: 8192,
};

function familyOf(name: string): string | undefined {
  const lower = name.toLowerCase();
  return FAMILIES.find(([re]) => re.test(lower))?.[1];
}

const MODE = /(?:^|[-/_])(cbc|ecb|gcm|ccm|ctr|cfb\d*|ofb|xts|ocb|siv)(?:$|[-/_])/i;

interface Algo {
  family: string;
  primitive: CryptoPrimitive;
  /** Display name of the family when it carries a size, e.g. `SHA-256`. */
  label?: string;
  mode?: string;
  keySize?: number;
  curve?: string;
  sigHash?: string;
  /** The KDF a digest feeds, e.g. `HKDF`. */
  kdf?: string;
}

const PRIMITIVE: Record<string, CryptoPrimitive> = {
  rc4: "stream-cipher",
  chacha20: "stream-cipher",
  rsa: "pke",
  dsa: "signature",
  ecdsa: "signature",
  ed25519: "signature",
  ed448: "signature",
  ecdh: "key-agree",
  dh: "key-agree",
  x25519: "key-agree",
  x448: "key-agree",
  hkdf: "kdf",
  ecc: "other",
  "ml-kem": "kem",
  "ml-dsa": "signature",
  "slh-dsa": "signature",
};
const POST_QUANTUM = new Set(["ml-kem", "ml-dsa", "slh-dsa"]);
const HASHES = new Set(["md2", "md4", "md5", "sha1", "sha2", "sha3", "blake2", "ripemd160"]);

function defaultPrimitive(family: string): CryptoPrimitive {
  if (HASHES.has(family)) return "hash";
  return PRIMITIVE[family] ?? "block-cipher";
}

/** `ML-KEM-768`, `SLH-DSA-SHA2-128S`: the name holds the parameter set, as it was written. */
function postQuantumAlgo(name: string, family: string): Algo {
  const set = name.replace(/^(?:ml|slh)-?(?:kem|dsa)-?/i, "").toUpperCase();
  const label = set ? `${LABEL[family]}-${set}` : undefined;
  return { family, primitive: defaultPrimitive(family), ...(label ? { label } : {}) };
}

/** `SHA-256`, `SHA3-512`; undefined for a hash whose name carries no size. */
function hashLabel(name: string, family: string): string | undefined {
  const bits = /(224|256|384|512)/.exec(name)?.[1];
  if (!bits) return undefined;
  if (family === "sha2") return `SHA-${bits}`;
  return family === "sha3" ? `SHA3-${bits}` : undefined;
}

function cipherAlgo(name: string, family: string): Algo {
  const base = defaultPrimitive(family);
  const mode = base === "block-cipher" ? MODE.exec(name)?.[1]?.toLowerCase() : undefined;
  const bits = /(?:aes|camellia)[-_]?(128|192|256)/i.exec(name)?.[1];
  const aead = mode === "gcm" || mode === "ccm" || /poly1305/i.test(name);
  return {
    family,
    primitive: aead ? "ae" : base,
    ...(mode ? { mode } : {}),
    ...(bits ? { keySize: +bits } : {}),
  };
}

function signAlgo(name: string): Algo | undefined {
  const lower = name.toLowerCase();
  const hashFamily = familyOf(lower);
  const hash = hashFamily && HASHES.has(hashFamily) ? hashFamily : undefined;
  const asym = /ed25519|ed448|ecdsa|rsa|dsa/.exec(lower)?.[0];
  if (!hash && !asym) return undefined;
  return {
    family: asym ? (familyOf(asym) ?? "signature") : "signature",
    primitive: "signature",
    ...(hash ? { sigHash: hash } : {}),
    ...(hash && hashLabel(lower, hash) ? { label: hashLabel(lower, hash) } : {}),
  };
}

const KIND_PRIMITIVE: Partial<Record<Kind, CryptoPrimitive>> = {
  hash: "hash",
  mac: "mac",
  kdf: "kdf",
  keyagree: "key-agree",
};

/** Read a captured name as an algorithm; undefined when no family is recognised. */
function algoOf(name: string, kind: Kind, api: string): Algo | undefined {
  const named = familyOf(name);
  return named && POST_QUANTUM.has(named)
    ? postQuantumAlgo(name, named)
    : classicalAlgo(name, kind, api);
}

function classicalAlgo(name: string, kind: Kind, api: string): Algo | undefined {
  const k: Kind = /^hmac/i.test(name) ? "mac" : kind;
  if (k === "sign") return signAlgo(name);
  const bare = k === "mac" ? name.replace(/^hmac[-_]?/i, "") : name;
  const found = familyOf(bare);
  if (!found) return undefined;
  if (k === "cipher") return cipherAlgo(bare, found);
  // A curve named for key agreement (`createECDH("prime256v1")`) is ECDH on that curve.
  const family = k === "keyagree" && found === "ecc" ? "ecdh" : found;
  const keySize = MODP_BITS[bare.toLowerCase()];
  const label = hashLabel(bare, family);
  return {
    family,
    primitive: KIND_PRIMITIVE[k] ?? defaultPrimitive(family),
    ...(label ? { label } : {}),
    ...(keySize ? { keySize } : {}),
    ...(found === "ecc" ? { curve: bare } : {}),
    ...(k === "kdf" && family !== "hkdf" ? { kdf: api.toUpperCase() } : {}),
  };
}

function classify(a: Algo): { status: CryptoStatus; reason?: string } {
  if (a.sigHash && WEAK_SIG_HASH.has(a.sigHash))
    return { status: "broken", reason: `signature over ${LABEL[a.sigHash]}` };
  const broken = BROKEN[a.family];
  if (broken) return { status: "broken", reason: broken };
  if (SIZED.has(a.family) && a.keySize !== undefined && a.keySize < 2048)
    return { status: "broken", reason: `${LABEL[a.family]} key under 2048 bits` };
  if (SIZED.has(a.family) && a.keySize !== undefined && a.keySize < KEY_FLOOR_BITS)
    return {
      status: "under-floor",
      reason: `${LABEL[a.family]} key under kit's ${KEY_FLOOR_BITS}-bit floor`,
    };
  if (QUANTUM.has(a.family))
    return { status: "quantum-vulnerable", reason: "breakable by a large quantum computer" };
  return { status: "ok" };
}

function displayName(a: Algo): string {
  const base = a.label ?? LABEL[a.family] ?? a.family;
  if (a.sigHash) {
    const by = a.family === "signature" ? "" : ` with ${LABEL[a.family]}`;
    return `${a.label ?? LABEL[a.sigHash]} signature${by}`;
  }
  if (a.primitive === "mac") return `HMAC-${base}`;
  if (a.kdf) return `${a.kdf}-${base}`;
  const sized = a.keySize !== undefined ? `${base}-${a.keySize}` : base;
  const moded = a.mode ? `${sized}-${a.mode.toUpperCase()}` : sized;
  return a.curve ? `${moded} ${a.curve}` : moded;
}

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

const COMMENT = /^\s*(?:\/\/|#|\*|\/\*)/;

/** The text a size or curve is looked for in: up to 400 chars, cut at the next call of the same API. */
function after(text: string, m: RegExpExecArray): string {
  const rest = text.slice(m.index + m[0].length, m.index + m[0].length + 400);
  const next = rest.search(new RegExp(m[0].slice(0, 12).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  return next > 0 ? rest.slice(0, next) : rest;
}

function digestIn(tail: string): string | undefined {
  for (const q of tail.matchAll(/['"`]([\w-]+)['"`]/g)) {
    const name = q[1] ?? "";
    if (HASHES.has(familyOf(name) ?? "")) return name;
  }
  return undefined;
}

function namesOf(pat: Pattern, m: RegExpExecArray, tail: string): string[] {
  if (pat.digestAfter) {
    const d = digestIn(tail);
    return d ? [d] : [];
  }
  if (pat.fixed) return [pat.fixed];
  const raw = m[1] ?? "";
  return pat.multi ? raw.split(/[\s,]+/).filter(Boolean) : [raw];
}

function withExtras(a: Algo, pat: Pattern, tail: string): Algo {
  const size = pat.size?.exec(tail)?.[1] ?? MODP_BITS[pat.groupAfter?.exec(tail)?.[1] ?? ""];
  const curve = pat.curveAfter?.exec(tail)?.[1];
  return { ...a, ...(size ? { keySize: +size } : {}), ...(curve ? { curve } : {}) };
}

function toUse(file: string, line: number, api: string, a: Algo): CryptoUse {
  const { status, reason } = classify(a);
  return {
    file,
    line,
    api,
    algorithm: displayName(a),
    family: a.family,
    primitive: a.primitive,
    ...(a.mode ? { mode: a.mode } : {}),
    ...(a.keySize !== undefined ? { keySize: a.keySize } : {}),
    ...(a.curve ? { curve: a.curve } : {}),
    status,
    ...(reason ? { reason } : {}),
  };
}

function scanPattern(text: string, file: string, pat: Pattern, starts: number[]): CryptoUse[] {
  const out: CryptoUse[] = [];
  pat.re.lastIndex = 0;
  for (let m = pat.re.exec(text); m; m = pat.re.exec(text)) {
    const line = lineAt(starts, m.index);
    const lineText = text.slice(starts[line - 1] ?? 0, m.index);
    if (COMMENT.test(lineText)) continue;
    const tail = after(text, m);
    for (const name of namesOf(pat, m, tail)) {
      const a = algoOf(name, pat.kind, pat.api);
      if (a) out.push(toUse(file, line, pat.api, withExtras(a, pat, tail)));
    }
  }
  return out;
}

/** Every algorithm one file names, in line order. `file` is the path shown in findings. */
export function scanCryptoText(text: string, file: string): CryptoUse[] {
  const starts = lineStarts(text);
  const uses = PATTERNS.filter((pat) => pat.ext.test(file)).flatMap((pat) =>
    scanPattern(text, file, pat, starts),
  );
  return uses.sort((a, b) => a.line - b.line);
}
