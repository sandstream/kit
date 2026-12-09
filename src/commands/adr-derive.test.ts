import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveAdrs } from "./adr-derive.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

/** Write a repo where `commands` imports `utils` 5× and `utils` never reciprocates. */
const seed = (extra: Record<string, string> = {}): string => {
  const root = mkdtempSync(join(tmpdir(), "kit-derive-"));
  mkdirSync(join(root, "src", "commands"), { recursive: true });
  mkdirSync(join(root, "src", "utils"), { recursive: true });
  for (let i = 0; i < 5; i++) {
    writeFileSync(join(root, "src", "utils", `u${i}.ts`), "export const x = 1;\n");
    writeFileSync(join(root, "src", "commands", `c${i}.ts`), `import "../utils/u${i}.js";\n`);
  }
  for (const [relPath, body] of Object.entries(extra)) {
    mkdirSync(join(root, relPath, ".."), { recursive: true });
    writeFileSync(join(root, relPath), body);
  }
  return root;
};

/** An ADR whose rule forbids every `../` import from `paths`. */
const leafAdr = (status: string, paths: string): string =>
  [
    "---",
    "id: ADR-0001",
    "title: a leaf folder",
    `status: ${status}`,
    "---",
    "",
    "```toml kit-enforce",
    "[[forbid_import]]",
    'import = "^\\\\.\\\\./"',
    `paths = "${paths}"`,
    "```",
    "",
  ].join("\n");

describe("deriveAdrs — a proposal is not shown until the repo disproves nothing", () => {
  let dir = "";

  after(() => rmTemp(dir));

  it("proposes the asymmetric direction, verified against the real repo", async () => {
    dir = seed();
    const { buildRepoGraph } = await import("./repomap.js");
    const out = deriveAdrs(dir, buildRepoGraph(dir), { minSupport: 5 });
    assert.ok(out);
    assert.equal(out.root, "src");
    assert.equal(out.rejected.length, 0);
    const hit = out.proposed.find((p) => p.candidate.from === "utils");
    assert.ok(hit, "utils → commands should survive verification");
    assert.equal(hit.candidate.to, "commands");
    assert.match(hit.draft, /status: proposed/);
  });

  it("REJECTS a candidate whose rule fires today — the graph proposes, the evaluator disproves", async () => {
    // The over-match the verification pass exists for: a nested dir named after another
    // bucket, so `../commands/` resolves INSIDE utils and no cross-bucket edge exists.
    dir = seed({
      "src/utils/commands/x.ts": "export const y = 1;\n",
      "src/utils/deep/z.ts": 'import "../commands/x.js";\n',
    });
    const { buildRepoGraph } = await import("./repomap.js");
    const out = deriveAdrs(dir, buildRepoGraph(dir), { minSupport: 5 });
    assert.ok(out);
    assert.equal(out.proposed.length, 0, "an over-matching rule must not be proposed");
    assert.equal(out.rejected.length, 1);
    assert.match(out.rejected[0].reason, /fires today/);
    assert.match(out.rejected[0].reason, /src\/utils\/deep\/z\.ts/);
  });

  it("returns null when there is no source root to reason about", async () => {
    dir = mkdtempSync(join(tmpdir(), "kit-derive-empty-"));
    mkdirSync(join(dir, "pkg", "a"), { recursive: true });
    writeFileSync(join(dir, "pkg", "a", "x.ts"), "export const x = 1;\n");
    const { buildRepoGraph } = await import("./repomap.js");
    assert.equal(deriveAdrs(dir, buildRepoGraph(dir), {}), null);
  });
});

describe("deriveAdrs: a rule an accepted ADR already enforces is skipped, not proposed", () => {
  it("SKIPS a candidate whose edge an accepted ADR already forbids, and says which ADR", async () => {
    // kit's own ADR-0006 shape: every `../` import out of src/utils is already forbidden,
    // so proposing "utils never imports commands" would duplicate an accepted rule.
    const dir = seed({ "docs/adr/0001-utils-leaf.md": leafAdr("accepted", "src/utils/**") });
    const { buildRepoGraph } = await import("./repomap.js");
    const out = deriveAdrs(dir, buildRepoGraph(dir), { minSupport: 5 });
    rmTemp(dir);
    assert.ok(out);
    assert.equal(
      out.proposed.find((p) => p.candidate.from === "utils"),
      undefined,
      "a rule an accepted ADR already enforces must not be proposed again",
    );
    assert.equal(out.skipped.length, 1);
    assert.equal(out.skipped[0].candidate.from, "utils");
    assert.equal(out.skipped[0].adrId, "ADR-0001");
  });

  it("still proposes when the ADR covers another folder or is not accepted", async () => {
    for (const [status, paths] of [
      ["accepted", "src/commands/**"],
      ["proposed", "src/utils/**"],
    ]) {
      const dir = seed({ "docs/adr/0001-utils-leaf.md": leafAdr(status, paths) });
      const { buildRepoGraph } = await import("./repomap.js");
      const out = deriveAdrs(dir, buildRepoGraph(dir), { minSupport: 5 });
      assert.ok(out);
      assert.equal(out.skipped.length, 0, `${status} ${paths}`);
      assert.ok(
        out.proposed.find((p) => p.candidate.from === "utils"),
        `${status} ${paths}`,
      );
      rmTemp(dir);
    }
  });
});
