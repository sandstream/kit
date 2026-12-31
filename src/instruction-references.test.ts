/**
 * Dead references on ordinary instruction lines. kit-research agentic-testbench-vs-kit: five broken
 * references in one project, and kit named only the one on a rule line.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkInstructionConstraints } from "./check-instruction-constraints.js";
import { openLookup } from "./instruction-constraints-repo.js";
import { scanReferences } from "./instruction-references.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

type Ctx = { after(fn: () => void): void };

function project(t: Ctx, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-references-"));
  t.after(() => rmTemp(root));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

const dead = (root: string): string[] =>
  scanReferences(root, openLookup(root)).dead.map((d) => `${d.file}:${d.line} ${d.token} ${d.why}`);

const BASE = { "src/real.ts": "export {};\n", "package.json": '{"scripts":{"lint":"x"}}' };

describe("dead references in instruction files", () => {
  it("names a file, a script and an import that do not exist", (t) => {
    const root = project(t, {
      ...BASE,
      "AGENTS.md": [
        "The router lives in `src/router.ts`.",
        "Read `src/real.ts` first.",
        "```",
        "npm run lint:all",
        "npm run lint",
        "```",
      ].join("\n"),
      "CLAUDE.md": "@docs/rules.md\n@AGENTS.md\n",
    });
    assert.deepEqual(dead(root), [
      "AGENTS.md:1 src/router.ts missing",
      "AGENTS.md:4 npm run lint:all script",
      "CLAUDE.md:1 @docs/rules.md import",
    ]);
    const row = checkInstructionConstraints(root).find(
      (r) => r.name === "instruction files naming missing files",
    );
    assert.equal(row?.status, "warn");
    assert.equal(row?.severity, "low");
  });

  it("reads a script name at the end of a sentence without the full stop", (t) => {
    const root = project(t, { ...BASE, "AGENTS.md": "Then npm run lint.\nOr npm run gone.\n" });
    assert.deepEqual(dead(root), ["AGENTS.md:2 npm run gone script"]);
  });

  it("leaves rule lines to the rule row, so nothing is listed twice", (t) => {
    const root = project(t, { ...BASE, "AGENTS.md": "Always update `src/schema.ts`.\n" });
    assert.deepEqual(dead(root), []);
  });

  it("is quiet about names that are not files of this project", (t) => {
    const root = project(t, {
      ...BASE,
      "AGENTS.md": [
        "Branch from `origin/main` in `acme/app`.",
        "`src/pkg.CellText` cleans output; link to `src/thing.ts:12`.",
        "The build writes `src/out.json`.",
        "Run `npm run <script>` or `npm run test:*`.",
        "Ask @someone about @acme/ui.",
        "`src/router.ts` was removed.",
        "The entry point is `src/real.ts`; there is no",
        "`src/main.ts`.",
      ].join("\n"),
      "CLAUDE.md": "Ask @someone about @acme/ui, or read `@docs/none.md`.\n",
      ".claude/skills/x/SKILL.md": "See `src/other.ts`.\n",
    });
    assert.deepEqual(dead(root), []);
  });

  it("reads an import only where the harness expands it", (t) => {
    const root = project(t, { ...BASE, "AGENTS.md": "@docs/rules.md\n" });
    assert.deepEqual(dead(root), []);
  });

  it("accepts a script any package.json in the tree has, and says nothing without one", (t) => {
    const nested = project(t, {
      ...BASE,
      "web/package.json": '{"scripts":{"dev":"x"}}',
      "AGENTS.md": "`npm run dev`\n",
    });
    assert.deepEqual(dead(nested), []);
    const none = project(t, { "AGENTS.md": "`npm run dev`\n" });
    assert.deepEqual(dead(none), []);
  });

  it("reports an unreadable package.json as incomplete, never as a missing script", (t) => {
    const root = project(t, { "package.json": "{", "AGENTS.md": "`npm run dev`\n" });
    const scan = scanReferences(root, openLookup(root));
    assert.deepEqual(scan.dead, []);
    assert.deepEqual(scan.incomplete, ["package.json (unread)"]);
  });
});
