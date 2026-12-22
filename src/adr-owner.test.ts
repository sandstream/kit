import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseAdr } from "./adr.js";
import { ownerOf } from "./adr-owner.js";

describe("owner in ADR frontmatter (ADR-0014 step 2)", () => {
  const withOwner = (extra: string): string =>
    `---\nid: ADR-0099\ntitle: T\nstatus: accepted\n${extra}---\n\n# body\n`;

  it("reads one owner, a list of areas, or none", () => {
    assert.deepEqual(parseAdr(withOwner("owner: person\n"))?.owner, ["person"]);
    assert.deepEqual(parseAdr(withOwner("owner: [review, platform]\n"))?.owner, [
      "review",
      "platform",
    ]);
    assert.deepEqual(parseAdr(withOwner("owner:\n  - keys\n"))?.owner, ["keys"]);
    assert.deepEqual(parseAdr(withOwner(""))?.owner, []);
  });

  it("takes no guess from a bracket it could not read as a list", () => {
    assert.deepEqual(ownerOf([], "[keys"), []);
    assert.deepEqual(ownerOf([], undefined), []);
  });
});
