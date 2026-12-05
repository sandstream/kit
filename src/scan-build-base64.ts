/**
 * Base64 string literals passed to a decoder, for `kit security scan-build`.
 *
 * A shape scanner cannot see a key that a bundle stores as base64 and decodes at run time
 * (`atob("c2tf…")`), so the build scan passed it (kit-research gate battery, row S06-base64).
 * Decoding every base64-looking run in a bundle would read fonts, images and wasm as text, so only
 * a literal that is the argument of an explicit decoder is decoded: `atob(…)`, `b64decode(…)`,
 * `urlsafe_b64decode(…)` and `Buffer.from(…, "base64" | "base64url")`. The caller applies the build
 * patterns to the decoded text. Other encodings (hex, split strings, XOR) stay out of reach of a
 * shape scanner.
 */

export interface DecodedLiteral {
  /** Offset of the literal in the scanned text, so a finding reports the literal's line. */
  offset: number;
  decoded: string;
}

/** 64 KiB of base64: room for an encoded config, not for an embedded asset. */
const MAX_LITERAL = 65_536;
const LITERAL = String.raw`(["'\x60])([A-Za-z0-9+/_-]{16,${MAX_LITERAL}}={0,2})`;
const DECODER_CALL = new RegExp(
  String.raw`\b(?:atob|b64decode|urlsafe_b64decode)\s*\(\s*b?${LITERAL}\1` +
    String.raw`|\bBuffer\.from\s*\(\s*${LITERAL}\3\s*,\s*["'\x60]base64(?:url)?["'\x60]`,
  "g",
);

export function base64DecoderLiterals(text: string): DecodedLiteral[] {
  const literals: DecodedLiteral[] = [];
  for (const match of text.matchAll(DECODER_CALL)) {
    const value = match[2] ?? match[4];
    // Node's base64 decoder reads both the standard and the URL-safe alphabet.
    const decoded = Buffer.from(value, "base64").toString("latin1");
    literals.push({ offset: match.index, decoded });
  }
  return literals;
}
