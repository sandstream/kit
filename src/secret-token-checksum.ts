/**
 * The checksum GitHub and npm put in their tokens, for the `secrets scan` fallback.
 *
 * GitHub: "A 32 bit checksum in the last 6 digits of each token … We start the implementation with
 * a CRC32 algorithm … We then encode the result with a Base62 implementation, using leading zeros
 * for padding as needed", without changing the 40-character length
 * (https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/).
 * That covers `ghp_`, `gho_`, `ghu_`, `ghs_` and `ghr_`: a prefix and 36 base62 characters, of which
 * the last six are the checksum. npm: "The last six characters of the tokens consist of CRC32
 * checksum", encoded in Base62, and the tokens "follow the established format of GitHub
 * authentication tokens" (https://github.blog/changelog/2021-09-23-npm-has-a-new-access-token-format/).
 *
 * Neither post states the base62 digit order or exactly which characters the CRC32 covers. Rather
 * than guess and drop real tokens, a token passes when any of the four readings holds: digits in the
 * order 0-9A-Za-z or 0-9a-zA-Z, over the 30 characters after the prefix or over the prefix with them.
 * A random string passes one of the four by chance with probability about 4 in 2^32.
 *
 * Not covered: `github_pat_` (GitHub documents no checksum for it), and the stateless `ghs_<app
 * id>_<JWT>` installation token, which has no 36-character body. Both are reported on shape alone.
 *
 * Detection only. Redaction keeps going by shape, because redaction has to over-match.
 */

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

/** IEEE 802.3 CRC-32 (the one zlib computes) of an ASCII string. */
export function crc32Ascii(text: string): number {
  let crc = 0xffffffff;
  for (let i = 0; i < text.length; i++) {
    crc = CRC_TABLE[(crc ^ text.charCodeAt(i)) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const DIGITS = "0123456789";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
/** The two base62 digit orders in use: 0-9A-Za-z, and 0-9a-zA-Z. */
export const BASE62_ORDERS = [DIGITS + UPPER + LOWER, DIGITS + LOWER + UPPER] as const;

/** `n` in base62, most significant digit first, left-padded with zeros to six digits. */
export function base62Six(n: number, order: string): string {
  let out = "";
  for (let v = n; v > 0; v = Math.floor(v / 62)) out = order[v % 62] + out;
  return out.padStart(6, order[0]);
}

const CHECKSUMMED_TOKEN = /^(ghp|gho|ghu|ghs|ghr|npm)_([A-Za-z0-9]{30})([A-Za-z0-9]{6})$/;

/**
 * `"valid"` or `"invalid"` for a GitHub or npm token of the documented 40-character form, and
 * `"unchecked"` for anything else, which carries no checksum this module knows.
 */
export function tokenChecksum(raw: string): "valid" | "invalid" | "unchecked" {
  const m = CHECKSUMMED_TOKEN.exec(raw);
  if (!m) return "unchecked";
  const [, prefix, body, checksum] = m;
  for (const input of [body, `${prefix}_${body}`]) {
    const crc = crc32Ascii(input);
    if (BASE62_ORDERS.some((order) => base62Six(crc, order) === checksum)) return "valid";
  }
  return "invalid";
}
