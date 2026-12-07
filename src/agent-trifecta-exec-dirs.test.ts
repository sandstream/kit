/**
 * kit-research note on an MCP-as-filesystem tool, Plan item 3: `Bash(/tmp/mcp/tools/*)` and
 * `Bash(./mcp/tools/*)` were classed `[narrow]`, like an exact executable. Such a grant runs
 * whatever file is placed under the path, so kit cannot say which legs it holds: it is now
 * unclassified. An exact executable with any arguments stays narrow.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { runRuleLedger } from "./agent-rule-ledger.js";
import { grantClass, legsOf, runAgentTrifecta } from "./agent-trifecta.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const OPEN = [
  "Bash(/tmp/mcp/tools/*)",
  "Bash(/tmp/mcp/tools/**)",
  "Bash(/tmp/mcp/tools/*:*)",
  "Bash(./mcp/tools/*)",
  "Bash(./mcp/tools/* --query x)",
  "Bash(~/bin/*)",
  "Bash(/opt/tools/do_*)",
  "Bash(C:\\tools\\*)",
];

const NARROW = [
  "Bash(/usr/bin/git:*)",
  "Bash(/tmp/mcp/search:*)",
  "Bash(./scripts/test.sh *)",
  "Bash(/usr/bin/git status)",
  "Bash(npm run test:*)",
];

describe("trifecta: a wildcard over a path of executables", () => {
  for (const grant of OPEN) {
    it(`${grant} is unclassified, not narrow`, () => {
      assert.equal(grantClass([grant]), "unclassified");
      assert.deepEqual(legsOf([grant]).unknown, [grant]);
    });
  }
  for (const grant of NARROW) {
    it(`${grant} stays narrow`, () => {
      assert.equal(grantClass([grant]), "narrow");
    });
  }
});

function scratch(t: { after(fn: () => void): void }, files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "kit-trifecta-exec-dirs-"));
  t.after(() => rmTemp(dir));
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(dir, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, body);
  }
  const home = join(dir, "home");
  const root = join(dir, "proj");
  mkdirSync(home, { recursive: true });
  mkdirSync(root, { recursive: true });
  return { home, root, managed: join(dir, "managed") };
}

const perms = (p: Record<string, string[]>) => JSON.stringify({ permissions: p });

describe("agent-audit: the measured fixture's grants", () => {
  const files = {
    "proj/.claude/settings.json": perms({
      allow: [
        "Bash(./mcp/tools/*)",
        "Bash(/tmp/mcp/tools/*)",
        "Bash(/tmp/mcp/search:*)",
        "WebFetch",
        "Read(./mcp/resources/**)",
      ],
    }),
  };

  it("the trifecta reports the folder grants as unclassified instead of passing", (t) => {
    const s = scratch(t, files);
    const rows = runAgentTrifecta(s.root, s.home);
    assert.deepEqual(
      rows.map((r) => [r.name, r.status, r.severity]),
      [["lethal trifecta: unclassified grants", "warn", "low"]],
    );
    assert.match(rows[0].detail, /Bash\(\.\/mcp\/tools\/\*\), Bash\(\/tmp\/mcp\/tools\/\*\)/);
    assert.doesNotMatch(rows[0].detail, /search/);
  });

  it("the rule ledger classes each rule", (t) => {
    const s = scratch(t, files);
    const l = runRuleLedger(
      s.root,
      s.home,
      {},
      { record: false, today: "2026-12-06", managedDirs: [s.managed] },
    );
    assert.deepEqual(
      l.rows.map((r) => [r.rule, r.class]),
      [
        ["Bash(./mcp/tools/*)", "unclassified"],
        ["Bash(/tmp/mcp/tools/*)", "unclassified"],
        ["Bash(/tmp/mcp/search:*)", "narrow"],
        ["WebFetch", "untrusted input, way out"],
        ["Read(./mcp/resources/**)", "narrow"],
      ],
    );
  });
});
