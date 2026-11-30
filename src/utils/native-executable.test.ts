import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { executableFormat } from "./native-executable.js";
import { HEADER_CASES } from "./native-executable.test-support.js";

describe("executableFormat", () => {
  it("names each header, and leaves text, fonts, images and Java classes alone", () => {
    for (const [name, bytes, format] of HEADER_CASES)
      assert.equal(executableFormat(bytes), format, name);
  });

  it("an MZ whose e_lfanew points past the first 4 KB is still a PE", () => {
    const head = Buffer.alloc(8192);
    head.write("MZ", 0, "latin1");
    head.writeUInt32LE(6000, 0x3c);
    assert.match(executableFormat(head.subarray(0, 4096), 8192) ?? "", /^PE header beyond/);
  });
});
