import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { IMPORT_DEPTH, importPaths, resolveImports } from "./instruction-imports.js";

const read = (abs: string): string | null => {
  try {
    return readFileSync(abs, "utf8");
  } catch {
    return null;
  }
};

function tree(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const base = mkdtempSync(join(tmpdir(), "kit-imports-"));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  for (const [rel, text] of Object.entries(files)) {
    const path = join(base, ...rel.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return join(base, "p");
}

describe("importPaths", () => {
  it("reads @path outside code, stops at an unescaped space, skips quoted paths and emails", () => {
    const text = [
      "@AGENTS.md",
      "see @docs/a.md and @Design\\ Docs/b.md",
      'not @"quoted.md", not me@example.com, not `@span.md`',
      "```",
      "@fenced.md",
      "```",
    ].join("\n");
    assert.deepEqual(importPaths(text), ["AGENTS.md", "docs/a.md", "Design Docs/b.md"]);
  });
});

describe("resolveImports", () => {
  it("follows imports relative to the importing file, each file once", (t) => {
    const root = tree(t, {
      "p/CLAUDE.md": "@AGENTS.md\n@docs/a.md\n",
      "p/AGENTS.md": "@docs/a.md\n",
      "p/docs/a.md": "@b.md\n@../CLAUDE.md\n",
      "p/docs/b.md": "b\n",
    });
    assert.deepEqual(resolveImports(root, "CLAUDE.md", 4, read), [
      "AGENTS.md",
      "docs/a.md",
      "docs/b.md",
    ]);
  });

  it("stops at the depth bound", (t) => {
    const root = tree(t, {
      "p/CLAUDE.md": "@1.md\n",
      "p/1.md": "@2.md\n",
      "p/2.md": "@3.md\n",
      "p/3.md": "3\n",
    });
    assert.deepEqual(resolveImports(root, "CLAUDE.md", 2, read), ["1.md", "2.md"]);
    assert.equal(IMPORT_DEPTH["Claude Code"], 4);
    assert.equal(IMPORT_DEPTH["Codex"], undefined, "Codex expands no imports");
  });

  it("does not follow a path outside the project, a home path or a missing file", (t) => {
    const root = tree(t, {
      "p/CLAUDE.md": "@../outside.md\n@~/.claude/x.md\n@missing.md\n@docs\n",
      "p/docs/x.md": "x\n",
      "outside.md": "out\n",
    });
    assert.deepEqual(resolveImports(root, "CLAUDE.md", 4, read), []);
  });
});
