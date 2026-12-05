import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { crc32 } from "node:zlib";

import { BASE62_ORDERS, base62Six, crc32Ascii, tokenChecksum } from "./secret-token-checksum.js";

const [UPPER_FIRST, LOWER_FIRST] = BASE62_ORDERS;
const BODY = "FakeKitTestKey0123456789FakeKi";
const tok = (prefix: string, checksum: string) => [prefix, BODY + checksum].join("_");

describe("crc32Ascii and base62Six", () => {
  it("agree with zlib's CRC-32", () => {
    for (const s of ["", "a", BODY, "ghp_" + BODY]) assert.equal(crc32Ascii(s), crc32(s), s);
  });

  it("encode the test vectors of the ASF token standard, which follows GitHub's convention", () => {
    // https://tooling.apache.org/draft-asf-token-standard: 0xFFFFFFFF is 4gfFC3, and the CRC-32 of
    // 27 zeros is 0x816710BC, encoded 2MvMGi (0-9A-Za-z, most significant first, zero-padded).
    assert.equal(base62Six(0xffffffff, UPPER_FIRST), "4gfFC3");
    assert.equal(crc32Ascii("0".repeat(27)), 0x816710bc);
    assert.equal(base62Six(0x816710bc, UPPER_FIRST), "2MvMGi");
    assert.equal(base62Six(crc32Ascii("z".repeat(27)), UPPER_FIRST), "13hv5A");
    assert.equal(base62Six(0, UPPER_FIRST), "000000");
  });
});

describe("tokenChecksum", () => {
  it("accepts each of the four readings of the scheme", () => {
    const readings = [
      base62Six(crc32Ascii(BODY), UPPER_FIRST),
      base62Six(crc32Ascii(BODY), LOWER_FIRST),
      base62Six(crc32Ascii(`ghp_${BODY}`), UPPER_FIRST),
      base62Six(crc32Ascii(`ghp_${BODY}`), LOWER_FIRST),
    ];
    for (const checksum of readings) assert.equal(tokenChecksum(tok("ghp", checksum)), "valid");
  });

  it("rejects a checksum that holds under none of them", () => {
    assert.equal(tokenChecksum(tok("ghp", "000000")), "invalid");
    assert.equal(tokenChecksum(tok("npm", "zzzzzz")), "invalid");
  });

  it("checks only the documented 40-character form", () => {
    assert.equal(tokenChecksum(["ghp", BODY + "0000000"].join("_")), "unchecked");
    assert.equal(tokenChecksum(["ghp", BODY].join("_")), "unchecked");
    assert.equal(tokenChecksum(["github", "pat", BODY + BODY].join("_")), "unchecked");
    assert.equal(tokenChecksum(["ghs", "1234567", "eyJhbGciOiJIUzI1NiJ9"].join("_")), "unchecked");
    assert.equal(tokenChecksum(["ghx", BODY + "000000"].join("_")), "unchecked");
  });
});
