import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  KIT_BLOCK_BEGIN,
  KIT_BLOCK_END,
  KIT_INSTRUCTION,
  buildKitInstruction,
  upsertKitBlock,
  type UserRulesProfile,
} from "./agent-config.js";
import { hasBlock, withoutBlock } from "./agent-block-segments.js";

const ABOVE = "# Shop\n\nNever call the live payment API from tests.\n\n";
const BELOW = "\n## Deploy\n\nDeploy only from `main`.\n";
const FILE = upsertKitBlock(ABOVE).next + BELOW;
const count = (text: string, part: string) => text.split(part).length - 1;

/** What a cleanup of the file can leave behind. */
const DAMAGE: Record<string, (file: string) => string> = {
  "the end marker is gone": (f) => f.replace(KIT_BLOCK_END, ""),
  "the begin marker is gone": (f) => f.replace(KIT_BLOCK_BEGIN, ""),
  "both markers are gone": (f) => f.replace(KIT_BLOCK_BEGIN, "").replace(KIT_BLOCK_END, ""),
  "the begin marker is reworded": (f) => f.replace(KIT_BLOCK_BEGIN, "<!-- BEGIN kit (managed) -->"),
  "a long dash became a short one": (f) => f.replace("block — edit", "block - edit"),
  "the end marker is gone and a line is shortened": (f) =>
    f.replace(KIT_BLOCK_END, "").replace(/- Everything else:.*\n/, ""),
  "the file has Windows line ends and no end marker": (f) =>
    f.replace(KIT_BLOCK_END, "").replaceAll("\n", "\r\n"),
  "an earlier run already added a second block": (f) =>
    `${f.replace(KIT_BLOCK_END, "")}\n${KIT_BLOCK_BEGIN}\n\n${KIT_INSTRUCTION}\n\n${KIT_BLOCK_END}\n`,
  "a whole second copy is there": (f) => upsertKitBlock("").next + f,
};

describe("kit's block after a rules file was cleaned up", () => {
  for (const [name, damage] of Object.entries(DAMAGE)) {
    it(`becomes one block and keeps every line of the person's: ${name}`, () => {
      let text = damage(FILE);
      assert.equal(upsertKitBlock(text).action, "updated");
      for (let run = 1; run <= 3; run++) {
        text = upsertKitBlock(text).next;
        assert.equal(count(text, KIT_BLOCK_BEGIN), 1, `run ${run}`);
        assert.equal(count(text, KIT_BLOCK_END), 1, `run ${run}`);
        assert.equal(count(text, "## kit"), 1, `run ${run}`);
        for (const own of [
          "# Shop",
          "Never call the live payment API",
          "## Deploy",
          "only from `main`",
        ])
          assert.equal(count(text, own), 1, `run ${run}: ${own}`);
      }
      assert.equal(upsertKitBlock(text).action, "unchanged");
    });
  }

  it("leaves a whole block, and what is around it, byte for byte", () => {
    assert.deepEqual(upsertKitBlock(FILE), { next: FILE, action: "unchanged" });
  });

  it("keeps a line somebody wrote where the end marker was", () => {
    const text = FILE.replace(KIT_BLOCK_END, "- Ask before you change the schema.");
    assert.equal(count(upsertKitBlock(text).next, "- Ask before you change the schema."), 1);
  });

  it("repairs a block that carries a personal profile", () => {
    const profile: UserRulesProfile = {
      source: "x",
      text: "Answer in Swedish.",
      lineCount: 1,
      byteCount: 18,
      warnings: [],
    };
    const whole = upsertKitBlock(ABOVE, profile).next;
    const fixed = upsertKitBlock(whole.replace(KIT_BLOCK_END, ""), profile).next;
    assert.equal(fixed.trim(), whole.trim());
    assert.equal(count(fixed, buildKitInstruction(profile)), 1);
  });

  it("does not take the person's own heading or prose for kit's", () => {
    const own = "# Notes\n\n## kit\n\nOur camera kit is in room 4.\n";
    assert.equal(hasBlock(own, [KIT_INSTRUCTION]), false);
    assert.equal(withoutBlock(own, [KIT_INSTRUCTION]), own);
    assert.ok(upsertKitBlock(own).next.startsWith(own));
  });

  it("finds nothing of the person's in a file that holds only the block", () => {
    assert.equal(withoutBlock(upsertKitBlock("").next, [KIT_INSTRUCTION]).trim(), "");
  });
});
