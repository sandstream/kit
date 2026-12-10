/**
 * kit-research theo-t3-ten-videos-vs-kit: user-level skills are synced by scripts nobody reads,
 * and no repository records the change. kit records a digest per user-level agent file and reports
 * changes until a person accepts them.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  acceptUserSurfaces,
  baselinePath,
  diffSurfaces,
  userSurfaceDriftRows,
} from "./user-surface-drift.js";
import { securityCheckToJson } from "./check-run.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function home(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "kit-surface-drift-"));
  t.after(() => rmTemp(dir));
  const skill = join(dir, ".claude", "skills", "s", "SKILL.md");
  mkdirSync(dirname(skill), { recursive: true });
  writeFileSync(skill, "---\nname: s\ndescription: d\n---\nbody\n");
  return { dir, skill };
}

describe("diffSurfaces", () => {
  it("names added, changed and removed files", () => {
    const d = diffSurfaces({ a: "1", b: "2", c: "3" }, { a: "1", b: "9", d: "4" });
    assert.deepEqual(d, { added: ["d"], changed: ["b"], removed: ["c"] });
  });
});

describe("userSurfaceDriftRows", () => {
  it("records a baseline on the first run and passes after", (t) => {
    const { dir } = home(t);
    const first = userSurfaceDriftRows(dir, {}, true);
    assert.equal(first[0]?.status, "pass");
    assert.match(first[0]?.detail ?? "", /baseline recorded for 1/);
    assert.ok(existsSync(baselinePath(dir)));
    assert.match(userSurfaceDriftRows(dir, {}, true)[0]?.detail ?? "", /1 file\(s\) unchanged/);
  });

  it("reports paths for changed, added and removed files until accepted", (t) => {
    const { dir, skill } = home(t);
    const cmd = join(dir, ".claude", "commands", "c.md");
    mkdirSync(dirname(cmd), { recursive: true });
    const removed = join(dirname(cmd), "removed.md");
    writeFileSync(removed, "old instruction\n");
    userSurfaceDriftRows(dir, {}, true);
    appendFileSync(skill, "updated instruction\n");
    unlinkSync(removed);
    writeFileSync(cmd, "hi\n");
    for (let i = 0; i < 2; i++) {
      const r = userSurfaceDriftRows(dir, {}, true)[0];
      assert.equal(r?.status, "warn", "reported on every run, not only the first");
      assert.match(r?.detail ?? "", /changed ~\/\.claude\/skills\/s\/SKILL\.md/);
      assert.match(r?.detail ?? "", /added ~\/\.claude\/commands\/c\.md/);
      assert.equal(r.expectedReportedFindingCount, 3);
      assert.deepEqual(
        r.findingSources,
        [
          { file: "~/.claude/skills/s/SKILL.md", pattern: "user-surface-changed" },
          { file: "~/.claude/commands/c.md", pattern: "user-surface-added" },
          { file: "~/.claude/commands/removed.md", pattern: "user-surface-removed" },
        ].map((label) => ({
          severity: "medium",
          evidence: { status: "missing", reported: [label] },
        })),
      );
    }
    assert.equal(acceptUserSurfaces(dir, {}), 2);
    assert.equal(userSurfaceDriftRows(dir, {}, true)[0]?.status, "pass");
  });

  it("writes no baseline when it may not record", (t) => {
    const { dir } = home(t);
    assert.equal(userSurfaceDriftRows(dir, {}, false)[0]?.status, "skip");
    assert.equal(existsSync(baselinePath(dir)), false);
  });

  it("says nothing on a machine with no user-level agent files", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-surface-none-"));
    t.after(() => rmTemp(dir));
    assert.deepEqual(userSurfaceDriftRows(dir, {}, true), []);
  });
});

it("does not publish an absolute path or a traversal disguised as a user path alias", (t) => {
  const { dir } = home(t);
  userSurfaceDriftRows(dir, {}, true);
  const traversal = "~/.claude/..\\untrusted.md";
  const files = { [join(dir, "untrusted.md")]: "a".repeat(64), [traversal]: "b".repeat(64) };
  writeFileSync(baselinePath(dir), JSON.stringify({ version: 1, files }));
  const [r] = userSurfaceDriftRows(dir, {}, false);
  assert.equal(r.status, "warn");
  assert.equal(r.expectedReportedFindingCount, 3);
  assert.equal(r.findingSources?.[1].evidence.status, "invalid");
  assert.equal(r.findingSources?.[2].evidence.status, "invalid");
  assert.equal(JSON.stringify(r).includes(dir), false);
  assert.match(r.detail, /unverified path/);
  assert.doesNotMatch(r.detail, /untrusted\.md/);
  const projected = securityCheckToJson(r);
  assert.equal(projected.status, "warn");
  assert.equal(projected.scanIncomplete, true);
  assert.equal(projected.didNotRun, true);
  assert.deepEqual(projected.findingSources?.slice(1), [
    {
      severity: "medium",
      evidence: { status: "invalid", reported: [{ pattern: "user-surface-removed" }] },
    },
    {
      severity: "medium",
      evidence: { status: "invalid", reported: [{ pattern: "user-surface-removed" }] },
    },
  ]);
});

it("preserves the custom Codex home alias without publishing its absolute path", (t) => {
  const { dir } = home(t);
  const codex = join(dir, "agent-state");
  mkdirSync(codex);
  const instruction = join(codex, "AGENTS.md");
  writeFileSync(instruction, "first instruction\n");
  const env = { CODEX_HOME: codex };
  userSurfaceDriftRows(dir, env, true);
  writeFileSync(instruction, "second instruction\n");

  const [row] = userSurfaceDriftRows(dir, env, false);
  const json = securityCheckToJson(row);
  assert.equal(json.scanIncomplete, undefined);
  assert.deepEqual(json.findingSources, [
    {
      severity: "medium",
      evidence: {
        status: "missing",
        reported: [{ file: "$CODEX_HOME/AGENTS.md", pattern: "user-surface-changed" }],
      },
    },
  ]);
  assert.equal(JSON.stringify(json).includes(dir), false);
});

describe("kit agent-audit --accept-user-surfaces (real CLI)", () => {
  it("accepts the current files", (t) => {
    const { dir, skill } = home(t);
    const project = join(dir, "proj");
    mkdirSync(project);
    const cli = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [cli, "agent-audit", ...args], {
        cwd: project,
        encoding: "utf-8",
        env: {
          ...process.env,
          HOME: dir,
          USERPROFILE: dir,
          CODEX_HOME: "",
          KIT_NO_UPDATE_CHECK: "1",
          KIT_AUDIT_ANCHOR: "0",
          KIT_HIDE_HOOK_SKIP_BANNER: "1",
        },
        timeout: 60_000,
      });
    run();
    appendFileSync(skill, "more\n");
    assert.match(run().stdout, /1 user-level agent file\(s\) differ/);
    const accepted = run("--accept-user-surfaces");
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.match(accepted.stdout, /accepted 1 user-level agent file/);
    assert.match(run().stdout, /1 file\(s\) unchanged/);
  });
});
