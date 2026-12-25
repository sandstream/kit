/** Constants no reader can check (kit-research anacron-backdoor-vs-kit). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { unreadableConstants, unreadableConstantsNote } from "./review-unreadable-constants.js";

// Shape only: mixed case and digits, no meaning.
const BLOB = "aB3dE6gH9".repeat(8);
const patch = (line: string) => `@@ -1,2 +10,3 @@ f()\n context\n-old ${BLOB}\n+${line}\n context`;

describe("unreadableConstants", () => {
  it("names the file, line and length of an added constant, and never the constant", () => {
    const files = [{ filename: "src/x.c", patch: patch(`  puts("err ${BLOB}");`) }];
    assert.deepEqual(unreadableConstants(files), [{ path: "src/x.c", line: 11, length: 72 }]);
    const note = unreadableConstantsNote(files);
    assert.match(note, /blocks nothing[\s\S]*`src\/x\.c:11` adds 72 characters/);
    assert.ok(!note.includes(BLOB));
  });

  it("leaves tests, data, hashes, paths and names alone", () => {
    const quiet: [string, string][] = [
      ["src/x.test.ts", BLOB],
      ["pkg/x_test.go", BLOB],
      ["package-lock.json", BLOB],
      ["Dockerfile", `ARG TOOL_SHA256_AMD64=${"0a1b2c3d".repeat(8)}`],
      ["src/x.ts", "src/components/Navigation/header/MobileNavigationDrawerButtonGroup2.tsx"],
      ["src/x.ts", "const short = 'aB3dE6gH9'"],
    ];
    const files = quiet.map(([filename, line]) => ({ filename, patch: patch(line) }));
    assert.equal(unreadableConstantsNote([...files, { filename: "src/big.ts" }]), "");
  });

  it("keeps a path from the pull request inside its code span and caps the list", () => {
    const files = Array.from({ length: 12 }, () => ({ filename: "a`b\n.ts", patch: patch(BLOB) }));
    const note = unreadableConstantsNote(files);
    assert.match(note, /`a\?b\?\.ts:11`/);
    assert.match(note, /- and 2 more$/);
  });
});
