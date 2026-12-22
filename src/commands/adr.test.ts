import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  adrFindingKey,
  adrListState,
  cmdAdr,
  collectAdrFindings,
  freezeAdrBaseline,
  runAdrGate,
} from "./adr.js";
import { parseAdr } from "../adr.js";
import { baselineGet, type Baseline } from "../baseline.js";
import type { AdrViolation } from "../adr.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

describe("adrFindingKey", () => {
  it("is stable across line-number changes (excludes the line)", () => {
    const base: AdrViolation = {
      adrId: "ADR-0001",
      file: "src/web/h.ts",
      line: 3,
      rule: "forbid-import",
      detail: "pg",
      message: "no pg",
      kind: "violation",
    };
    const moved = { ...base, line: 99 };
    assert.equal(adrFindingKey(base), adrFindingKey(moved));
  });

  it("distinguishes different rule/file/detail", () => {
    const a: AdrViolation = {
      adrId: "ADR-1",
      file: "a.ts",
      line: 1,
      rule: "forbid-import",
      detail: "pg",
      message: "",
      kind: "violation",
    };
    assert.notEqual(adrFindingKey(a), adrFindingKey({ ...a, file: "b.ts" }));
    assert.notEqual(adrFindingKey(a), adrFindingKey({ ...a, detail: "mysql" }));
  });
});

describe("collectAdrFindings + freezeAdrBaseline (temp repo)", () => {
  let dir: string;

  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-adr-"));
    mkdirSync(join(dir, "docs", "adr"), { recursive: true });
    mkdirSync(join(dir, "src", "web"), { recursive: true });
    writeFileSync(
      join(dir, "docs", "adr", "ADR-0001.md"),
      [
        "---",
        "id: ADR-0001",
        "title: Web must not import pg",
        "status: accepted",
        "---",
        "",
        "```toml kit-enforce",
        "[[forbid_import]]",
        'import = "^pg$"',
        'paths = "src/web/**/*.ts"',
        "```",
        "",
      ].join("\n"),
    );
    writeFileSync(join(dir, "src", "web", "h.ts"), "import { Client } from 'pg'\n");
  });

  after(() => rmTemp(dir));

  it("finds the accepted ADR's violation", () => {
    const f = collectAdrFindings(dir);
    assert.equal(f.enforcedCount, 1);
    assert.equal(f.violations.length, 1);
    assert.equal(f.violations[0].detail, "pg");
  });

  it("freeze snapshots the finding into the baseline, and it then suppresses", () => {
    const baseline: Baseline = { version: 1, generated: "", categories: {} };
    const total = freezeAdrBaseline(baseline, dir);
    assert.equal(total, 1);

    const frozen = new Set(baselineGet(baseline, "adr", "violations"));
    const { violations } = collectAdrFindings(dir);
    const live = violations.filter((v) => !frozen.has(adrFindingKey(v)));
    assert.equal(live.length, 0, "the frozen violation is suppressed on re-check");
  });
});

describe("collectAdrFindings — an enforced_by pointer must point at something real", () => {
  let dir = "";

  const seed = (frontmatterExtra: string, status = "accepted"): string => {
    const root = mkdtempSync(join(tmpdir(), "kit-enforcedby-"));
    mkdirSync(join(root, "docs", "adr"), { recursive: true });
    writeFileSync(
      join(root, "docs", "adr", "0001-x.md"),
      `---\nid: ADR-0001\ntitle: X\nstatus: ${status}\n${frontmatterExtra}---\n\n# X\n`,
    );
    return root;
  };

  after(() => rmTemp(dir));

  it("fails when the named file does not exist — a claim of coverage that is not coverage", () => {
    dir = seed("enforced_by: [src/gone.test.ts]\n");
    const f = collectAdrFindings(dir);
    assert.equal(f.violations.length, 1);
    assert.equal(f.violations[0].detail, "src/gone.test.ts");
    assert.match(f.violations[0].message, /does not exist/);
  });

  it("fails the gate even when no accepted ADR carries enforce rules", async () => {
    // Was: runAdrGate returned ok whenever no ADR was enforced, so this finding printed and passed.
    dir = seed("enforced_by: [src/gone.test.ts]\n");
    assert.equal((await runAdrGate(dir)).ok, false);
  });

  it("passes when the file is there", () => {
    dir = seed("enforced_by: [src/here.test.ts]\n");
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src", "here.test.ts"), "// enforcement lives here\n");
    assert.equal(collectAdrFindings(dir).violations.length, 0);
  });

  it("ignores a non-accepted ADR — a proposal's pointer is not yet a claim", () => {
    dir = seed("enforced_by: [src/gone.test.ts]\n", "proposed");
    assert.equal(collectAdrFindings(dir).violations.length, 0);
  });

  it("is silent when the field is absent", () => {
    dir = seed("");
    assert.equal(collectAdrFindings(dir).violations.length, 0);
  });
});

describe("kit adr list: the label matches what holds the ADR", () => {
  const adr = (front: string, body = "prose only") => parseAdr(`---\n${front}\n---\n${body}`)!;

  it("an accepted ADR held by enforced_by files is not labelled 'documented, not enforced'", () => {
    // Was: ADR-0009 printed "documented, not enforced" above the two tests that enforce it.
    const s = adrListState(
      adr("id: A-9\ntitle: t\nstatus: accepted\nenforced_by: [src/x.test.ts, src/y.test.ts]"),
    );
    assert.equal(s.label, "enforced outside the grammar (2 files)");
    assert.equal(s.tone, "green");
  });

  it("an accepted ADR with neither rules nor enforced_by stays 'documented, not enforced'", () => {
    const s = adrListState(adr("id: A-4\ntitle: t\nstatus: accepted"));
    assert.deepEqual(s, { label: "documented, not enforced", tone: "yellow" });
  });

  it("a non-accepted ADR shows its status", () => {
    assert.deepEqual(adrListState(adr("id: A-1\ntitle: t\nstatus: proposed")), {
      label: "proposed",
      tone: "dim",
    });
  });
});

describe("kit adr list: a rule adr check reports as a gap is not listed as enforced", () => {
  /** Run `kit adr list` in `dir` and return what it printed, without colour codes. */
  const listOutput = async (dir: string): Promise<string> => {
    const lines: string[] = [];
    const [argv, cwd, log] = [process.argv, process.cwd(), console.log];
    process.argv = ["node", "kit", "adr", "list"];
    process.chdir(dir);
    console.log = (...parts: unknown[]) => lines.push(parts.join(" "));
    try {
      await cmdAdr();
    } finally {
      [process.argv, console.log] = [argv, log];
      process.chdir(cwd);
    }
    const ansi = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g");
    return lines.join("\n").replace(ansi, "");
  };

  it("shows the gap count that adr check gates on, for the same rule", async () => {
    // Was: `adr list` printed "enforced (1 rule)" while `adr check` reported that the
    // rule matches no file and so checks nothing.
    const dir = mkdtempSync(join(tmpdir(), "kit-adr-list-gap-"));
    mkdirSync(join(dir, "docs", "adr"), { recursive: true });
    mkdirSync(join(dir, "src", "a"), { recursive: true });
    writeFileSync(join(dir, "src", "a", "x.ts"), "export const x = 1;\n");
    const rule = '[[forbid_import]]\nimport = "^lodash$"\npaths = "nowhere/**"';
    writeFileSync(
      join(dir, "docs", "adr", "0001-gap.md"),
      `---\nid: ADR-0001\ntitle: t\nstatus: accepted\n---\n\n\`\`\`toml kit-enforce\n${rule}\n\`\`\`\n`,
    );
    try {
      assert.equal(collectAdrFindings(dir).gaps.length, 1, "adr check sees one gap");
      const out = await listOutput(dir);
      assert.doesNotMatch(out, /enforced \(1 rule\)/);
      assert.match(out, /ADR-0001 {2}t {2}\[1 rule, 1 gap\]/);
      assert.match(out, /matches no file that adr check reads/);
    } finally {
      rmTemp(dir);
    }
  });

  it("an accepted ADR whose rules all check something keeps the enforced label", () => {
    assert.deepEqual(
      adrListState(
        parseAdr(
          '---\nid: A\ntitle: t\nstatus: accepted\n---\n```toml kit-enforce\n[[forbid_import]]\nimport = "x"\npaths = "src/**"\n```\n',
        )!,
        0,
      ),
      { label: "enforced (1 rule)", tone: "green" },
    );
  });
});

describe("collectAdrFindings — an accepted ADR names its owner (ADR-0014 step 2)", () => {
  let dir = "";
  const AREAS = {
    areas: [{ id: 1, key: "keys", name: "Keys", adrs: [], owner: "person", prefix: [], exact: [] }],
  };

  const seed = (owner: string, status = "accepted", areas: unknown = AREAS): string => {
    rmTemp(dir);
    const root = mkdtempSync(join(tmpdir(), "kit-adr-owner-"));
    mkdirSync(join(root, "docs", "adr"), { recursive: true });
    writeFileSync(
      join(root, "docs", "adr", "0001-x.md"),
      `---\nid: ADR-0001\ntitle: X\nstatus: ${status}\n${owner}---\n\n# X\n`,
    );
    if (areas) {
      mkdirSync(join(root, "contracts"));
      writeFileSync(join(root, "contracts", "areas.json"), JSON.stringify(areas));
    }
    return root;
  };
  const messages = (root: string): string[] =>
    collectAdrFindings(root).violations.map((v) => v.message);

  after(() => rmTemp(dir));

  it("fails an accepted ADR with no owner when the repository has an area list", () => {
    dir = seed("");
    assert.deepEqual(messages(dir), [
      "ADR-0001 is accepted but names no owner: add owner: <area key> or owner: person (ADR-0014)",
    ]);
  });

  it("fails an owner that is neither an area key nor person", () => {
    dir = seed("owner: [keys, memroy]\n");
    assert.deepEqual(messages(dir), [
      "ADR-0001 names owner memroy, which is not an area in contracts/areas.json or person",
    ]);
  });

  it("passes an area key or person, and fails the gate otherwise", async () => {
    for (const owner of ["owner: keys\n", "owner: person\n"])
      assert.deepEqual(messages((dir = seed(owner))), [], owner);
    dir = seed("");
    assert.equal((await runAdrGate(dir)).ok, false);
  });

  it("asks nothing of a proposal, or of a repository without an area list", () => {
    dir = seed("", "proposed");
    assert.deepEqual(messages(dir), []);
    dir = seed("", "accepted", null);
    assert.deepEqual(messages(dir), []);
  });
});
