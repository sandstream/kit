import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseAdr } from "../adr.js";
import {
  adrNew,
  createAdrFile,
  nextAdrNumber,
  renderAdrTemplate,
  slugifyAdrTitle,
} from "./adr-new.js";

describe("kit adr new helpers", () => {
  it("computes next sequential number and clean slugs", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-adr-num-"));
    try {
      assert.equal(nextAdrNumber(dir), 1);
      writeFileSync(join(dir, "0001-first.md"), "# 1\n");
      writeFileSync(join(dir, "0014-owner.md"), "# 14\n");
      assert.equal(nextAdrNumber(dir), 15);
      assert.equal(slugifyAdrTitle("Use Ed25519 for Receipts!"), "use-ed25519-for-receipts");
      assert.equal(slugifyAdrTitle("   "), "untitled");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scaffolds a parseable proposed ADR under docs/adr and increments on subsequent calls", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-adr-new-"));
    try {
      mkdirSync(join(dir, "docs", "adr"), { recursive: true });
      writeFileSync(join(dir, "docs", "adr", "0003-existing.md"), "# existing\n");
      const first = createAdrFile(dir, "Prefer deterministic gates");
      assert.equal(first.id, "ADR-0004");
      assert.ok(first.filePath.endsWith(join("docs", "adr", "0004-prefer-deterministic-gates.md")));
      const parsed = parseAdr(readFileSync(first.filePath, "utf8"));
      assert.ok(parsed);
      assert.equal(parsed.id, "ADR-0004");
      assert.equal(parsed.status, "proposed");
      assert.equal(parsed.title, "Prefer deterministic gates");

      const second = createAdrFile(dir, "Second decision");
      assert.equal(second.id, "ADR-0005");
      assert.ok(renderAdrTemplate("ADR-0005", "Second decision").includes("## Consequences"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses empty title via adrNew CLI handler", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-adr-cli-"));
    try {
      assert.equal(await adrNew(dir, []), false);
      assert.equal(await adrNew(dir, ["Keep", "audit", "local"]), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
