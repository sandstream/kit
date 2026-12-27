import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readSkillPostures, runAgentSkillPosture, toolsPhrase } from "./agent-skill-posture.js";
import { parseSkillManifest, skillInvocationPosture } from "./skill/test.js";

function skill(root: string, name: string, frontmatter: string): void {
  const dir = join(root, ".claude", "skills", name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "SKILL.md"), `---\nname: ${name}\n${frontmatter}---\nBody.\n`);
}

function fixture(): { cwd: string; home: string; cleanup: () => void } {
  const base = mkdtempSync(join(tmpdir(), "kit-skill-posture-"));
  const cwd = join(base, "repo");
  const home = join(base, "home");
  mkdirSync(cwd);
  mkdirSync(home);
  skill(cwd, "fixture-audit", "description: Use when sweeping tests.\n");
  skill(
    home,
    "fixture-lint",
    "description: Use when linting.\nallowed-tools: Read, Grep, Bash(git log:*)\ndisable-model-invocation: true\n",
  );
  skill(home, "fixture-notes", "description: Use for notes.\nallowed-tools: []\n");
  skill(home, "fixture-any", "description: Use for all.\nallowed-tools: '*'\n");
  return { cwd, home, cleanup: () => rmSync(base, { recursive: true, force: true }) };
}

describe("skill posture phrases", () => {
  it("writes out the spec defaults when a skill declares nothing", () => {
    const m = parseSkillManifest("---\nname: a\ndescription: d\n---\nb");
    assert.deepEqual(toolsPhrase(m), {
      text: "allowed-tools not declared: no tool pre-approved",
      wildcard: false,
    });
    assert.equal(skillInvocationPosture(m), "model-invocable (default), user-invokable (default)");
  });

  it("prints declared values without the default marker", () => {
    const m = parseSkillManifest(
      "---\nname: a\nallowed-tools: Read, Bash\ndisable-model-invocation: true\nuser-invokable: false\n---\nb",
    );
    assert.deepEqual(toolsPhrase(m), {
      text: "allowed-tools (pre-approved): Read, Bash",
      wildcard: false,
    });
    assert.equal(skillInvocationPosture(m), "model-invocation disabled, not user-invokable");
  });
});

describe("runAgentSkillPosture", () => {
  it("lists project and user skills with their tools and invocation", (t) => {
    const f = fixture();
    t.after(f.cleanup);
    const rows = runAgentSkillPosture(f.cwd, f.home);
    const byName = new Map(rows.map((r) => [r.name, r]));
    assert.equal(
      byName.get("skill posture")?.detail,
      "4 skill(s): 1 in this checkout, 3 at user level",
    );
    assert.deepEqual(byName.get("skill fixture-audit (project)"), {
      category: "exposure",
      name: "skill fixture-audit (project)",
      status: "pass",
      detail:
        "allowed-tools not declared: no tool pre-approved; model-invocable (default), user-invokable (default)",
    });
    assert.equal(byName.get("skill fixture-lint (user)")?.status, "pass");
    assert.equal(
      byName.get("skill fixture-lint (user)")?.detail,
      "allowed-tools (pre-approved): Read, Grep, Bash(git log:*); model-invocation disabled, user-invokable (default)",
    );
    assert.match(byName.get("skill fixture-notes (user)")?.detail ?? "", /^allowed-tools: none;/);
    assert.equal(byName.get("skill fixture-any (user)")?.status, "warn");
    assert.ok(
      rows.every((r) => r.status !== "fail"),
      "posture never fails the audit",
    );
  });

  it("says so when there are no skills, and reads a checkout that is the home dir once", (t) => {
    const f = fixture();
    t.after(f.cleanup);
    const empty = join(f.cwd, "sub");
    mkdirSync(empty);
    assert.deepEqual(
      runAgentSkillPosture(empty, empty).map((r) => r.detail),
      ["no skills in any harness skill folder kit reads, here or at user level"],
    );
    assert.equal(readSkillPostures(f.home, f.home).length, 3);
    assert.ok(readSkillPostures(f.home, f.home).every((p) => p.scope === "project"));
  });

  it("strips control characters from a skill directory name", (t) => {
    if (process.platform === "win32") {
      t.skip("Windows does not allow control characters in file names");
      return;
    }
    const f = fixture();
    t.after(f.cleanup);
    skill(f.cwd, "evil\u001b[31m", "allowed-tools: Read\n");
    const names = runAgentSkillPosture(f.cwd, f.home).map((r) => r.name);
    assert.ok(names.includes("skill evil[31m (project)"), names.join(" | "));
  });
});

it("binds the wildcard to the effective alias declaration in the same skill file", (t) => {
  const f = fixture();
  t.after(f.cleanup);
  const codexHome = join(f.home, "private-skill-fixture-home");
  const dir = join(codexHome, "skills", "effective");
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, "SKILL.md"),
    [
      "---",
      "name: effective",
      "description: |",
      "  allowed-tools: inert description text",
      "allowed-tools: Read",
      "allowed_tools:",
      "  - 'all'",
      "---",
      "Inert body.",
      "allowed-tools: ignored body text",
    ].join("\r\n"),
  );
  const row = runAgentSkillPosture(f.cwd, f.home, { CODEX_HOME: codexHome }).find(({ name }) =>
    name.includes("skill effective"),
  );
  assert.equal(row?.status, "warn");
  assert.equal(row?.hasFindings, true);
  assert.equal(row?.expectedLocatedFindingCount, 1);
  assert.deepEqual(row?.findingSources, [
    {
      evidence: {
        status: "located",
        locations: [
          {
            file: "$CODEX_HOME/skills/effective/SKILL.md",
            line: 6,
            pattern: "skill-allowed-tools-wildcard",
          },
        ],
      },
    },
  ]);
  assert.doesNotMatch(
    JSON.stringify(row),
    /private-skill-fixture-home|inert description text|ignored body text/,
  );
});

it("keeps an incomplete manifest separate from an observed missing declaration", (t) => {
  const f = fixture();
  t.after(f.cleanup);
  for (const [name, source] of [
    ["unclosed", "---\nname: unclosed\nallowed-tools: '*'\n"],
    ["malformed", "---\nname: malformed\nallowed-tools: ['*'\n---\nInert body."],
    ["quoted-key", '---\nname: quoted\n"allowed-tools": [Read]\n---\nInert body.'],
    ["mapping", "---\nname: mapping\nallowed-tools:\n  mode: Read\n---\nInert body."],
    ["body-boundary", "---\n---\nallowed-tools: '*'\n---\nInert body."],
    ["inline-comment", "---\nallowed-tools: all # note\n---\nBody."],
    ["block-comment", "---\nallowed-tools:\n  - all # note\n---\nBody."],
    ["indentless-list", "---\nallowed-tools:\n- all\n---\nBody."],
    ["interrupted-list", "---\nallowed-tools:\n  - Read\n# note\n  - all\n---\nBody."],
    ["continued-scalar", "---\nallowed-tools: Read\n  all\n---\nBody."],
    ["yaml-alias", "---\nx: &toolset [all]\nallowed-tools: *toolset\n---\nBody."],
    ["yaml-tag", "---\nallowed-tools: !custom [all]\n---\nBody."],
    ["nested-flow", "---\nallowed-tools: [Read, [all]]\n---\nBody."],
    ["yaml-merge", "---\nx: &base {allowed-tools: [all]}\n<<: *base\n---\nBody."],
    ["commented-header", "--- # metadata\nallowed-tools: all\n---\nBody."],
    ["invalid-utf8", Buffer.from([0xff])],
  ] as const) {
    const dir = join(f.cwd, ".claude", "skills", name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "SKILL.md"), source);
  }
  const rows = runAgentSkillPosture(f.cwd, f.home);
  for (const name of [
    "unclosed",
    "malformed",
    "quoted-key",
    "mapping",
    "body-boundary",
    "inline-comment",
    "block-comment",
    "indentless-list",
    "interrupted-list",
    "continued-scalar",
    "yaml-alias",
    "yaml-tag",
    "nested-flow",
    "yaml-merge",
    "commented-header",
    "invalid-utf8",
  ]) {
    const row = rows.find(({ name: label }) => label === `skill ${name} (project)`);
    assert.equal(row?.status, "warn");
    assert.equal(row?.evidenceStatus, "malformed");
    assert.equal(row?.scanIncomplete, true);
    assert.equal(row?.hasFindings, undefined);
    assert.equal(row?.findingSources, undefined);
  }
});

it("rejects ambiguous bounded-looking YAML and preserves a quoted scoped tool", (t) => {
  const f = fixture();
  t.after(f.cleanup);
  skill(f.cwd, "empty-item", "allowed-tools: [,]\n");
  skill(f.cwd, "key-value", "allowed-tools:\n  - Bash(example: all)\n");
  skill(f.cwd, "quoted-tool", 'allowed-tools: ["Bash(example: *)", Read]\n');
  const indented = join(f.cwd, ".claude", "skills", "indented-root");
  mkdirSync(indented, { recursive: true });
  writeFileSync(join(indented, "SKILL.md"), "---\n  allowed-tools: all\n---\nBody.");
  const rows = runAgentSkillPosture(f.cwd, f.home);
  const get = (name: string) => rows.find((row) => row.name === `skill ${name} (project)`);
  for (const name of ["empty-item", "key-value", "indented-root"]) {
    assert.equal(get(name)?.evidenceStatus, "malformed", name);
    assert.equal(get(name)?.hasFindings, undefined, name);
  }
  assert.equal(get("quoted-tool")?.status, "pass");
});

it("keeps an unavailable skill read separate from malformed frontmatter", (t) => {
  const f = fixture();
  t.after(f.cleanup);
  skill(f.cwd, "unavailable", "allowed-tools: ['*']\n");
  truncateSync(join(f.cwd, ".claude", "skills", "unavailable", "SKILL.md"), 8 * 1024 * 1024 + 1);
  const row = runAgentSkillPosture(f.cwd, f.home).find(
    ({ name }) => name === "skill unavailable (project)",
  );
  assert.equal(row?.status, "warn");
  assert.equal(row?.evidenceStatus, "unavailable");
  assert.equal(row?.didNotRun, true);
  assert.equal(row?.scanIncomplete, true);
  assert.equal(row?.hasFindings, undefined);
  assert.equal(row?.findingSources, undefined);
});

describe("kit agent-audit prints the skill posture", () => {
  it("shows each skill and keeps exit 0", (t) => {
    const f = fixture();
    t.after(f.cleanup);
    const cli = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
    const r = spawnSync(process.execPath, [cli, "agent-audit"], {
      cwd: f.cwd,
      env: { ...process.env, HOME: f.home, USERPROFILE: f.home, NO_COLOR: "1" },
      encoding: "utf8",
    });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(
      r.stdout,
      /✓ skill fixture-audit \(project\) {2}allowed-tools not declared: no tool pre-approved/,
    );
    assert.match(
      r.stdout,
      /✓ skill fixture-lint \(user\) {2}allowed-tools \(pre-approved\): Read, Grep, Bash\(git log:\*\)/,
    );
  });
});

describe("skill posture reads Codex's skill directories", () => {
  function codexSkill(root: string, rel: string, name: string, frontmatter: string): void {
    const dir = join(root, ...rel.split("/"), name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "SKILL.md"), `---\nname: ${name}\n${frontmatter}---\nBody.\n`);
  }

  it("lists .agents/skills and .codex/skills in the checkout and at user level", (t) => {
    const f = fixture();
    t.after(f.cleanup);
    codexSkill(f.cwd, ".agents/skills", "lookup", "allowed-tools: Read\n");
    codexSkill(f.cwd, ".codex/skills", "fmt", "description: Format.\n");
    codexSkill(f.home, ".agents/skills", "shared", "allowed-tools: Read\n");
    const codexDir = join(f.home, "codex-home");
    codexSkill(codexDir, "skills", "legacy", "allowed-tools: Read\n");
    const rows = runAgentSkillPosture(f.cwd, f.home, { CODEX_HOME: codexDir });
    const names = rows.map((r) => r.name);
    for (const want of [
      "skill lookup (project, .agents/skills)",
      "skill fmt (project, .codex/skills)",
      "skill shared (user, ~/.agents/skills)",
      "skill legacy (user, $CODEX_HOME/skills)",
    ]) {
      assert.ok(names.includes(want), `${want} missing: ${names.join(" | ")}`);
    }
    assert.equal(rows[0].detail, "8 skill(s): 3 in this checkout, 5 at user level");
  });

  it("lists a skill linked from ~/.agents/skills into ~/.claude/skills once", (t) => {
    if (process.platform === "win32") {
      t.skip("directory symlinks need elevation or developer mode on Windows");
      return;
    }
    const f = fixture();
    t.after(f.cleanup);
    codexSkill(f.home, ".agents/skills", "linked", "allowed-tools: Read\n");
    symlinkSync(
      join(f.home, ".agents", "skills", "linked"),
      join(f.home, ".claude", "skills", "linked"),
    );
    const linked = readSkillPostures(f.cwd, f.home).filter((p) => p.dir === "linked");
    assert.equal(linked.length, 1);
    assert.equal(linked[0].base, "~/.claude/skills");
  });
});

it("warns low for Bash with no command named, and names folders with only a skill.toml", (t) => {
  const f = fixture();
  t.after(f.cleanup);
  skill(f.cwd, "any-bash", "allowed-tools: Read, Bash(*)\n");
  skill(f.cwd, "named-bash", "allowed-tools: Bash(git status:*), Write\n");
  mkdirSync(join(f.cwd, ".codex", "skills", "toml-only"), { recursive: true });
  writeFileSync(join(f.cwd, ".codex", "skills", "toml-only", "skill.toml"), 'name = "x"\n');
  const rows = runAgentSkillPosture(f.cwd, f.home, {});
  const find = (name: string) => rows.find((r) => r.name.includes(name));
  assert.deepEqual([find("any-bash")?.status, find("any-bash")?.severity], ["warn", "low"]);
  assert.equal(find("named-bash")?.status, "pass");
  assert.match(find("folders not read")?.detail ?? "", /\.codex\/skills\/toml-only \(skill\.toml/);
});
