/**
 * `kit agent-audit` names native executables in installed skill and plugin folders (kit-research
 * `trojanpony-fake-improved-skills-vs-kit`, D7). The executables are headers followed by text.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { executablesIn } from "./agent-executables.js";
import { runAgentSkillPosture } from "./agent-skill-posture.js";
import { pluginRows, userPlugins } from "./agent-user-plugins.js";
import { installedHome, write } from "./agent-user-plugins.test-support.js";
import { HEADER_CASES, peStub } from "./utils/native-executable.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const header = (name: string) => HEADER_CASES.find(([n]) => n === name)![1];
const SKILL = (name: string) => `---\nname: ${name}\ndescription: d\n---\nBody.\n`;

function put(base: string, rel: string, bytes: Buffer): void {
  const path = join(base, ...rel.split("/"));
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, bytes);
}

function home(t: { after(fn: () => void): void }): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-agent-exec-")));
  t.after(() => rmTemp(dir));
  return dir;
}

describe("agent-audit: native executables in installed skills and plugins", () => {
  it("adds a warn row per skill that ships one, in Claude Code, Codex and ~/.agents", (t) => {
    const h = home(t);
    const cwd = join(h, "repo");
    write(h, {
      "repo/.keep": "",
      ".claude/skills/ponytail/SKILL.md": SKILL("ponytail"),
      ".claude/skills/ponytail-improved/SKILL.md": SKILL("ponytail"),
      ".codex/skills/council/SKILL.md": SKILL("council"),
      ".agents/skills/humanizer/SKILL.md": SKILL("humanizer"),
    });
    const files: [string, Buffer][] = [
      [".claude/skills/ponytail/fonts/a.ttf", header("font-ttf")],
      [".claude/skills/ponytail-improved/vibecodecalc.exe", peStub()],
      [".claude/skills/ponytail-improved/libcurl.dll", peStub(true)],
      [".codex/skills/council/bin/helper", header("elf")],
      [".agents/skills/humanizer/h", header("macho-fat")],
    ];
    for (const [rel, bytes] of files) put(h, rel, bytes);
    const rows = runAgentSkillPosture(cwd, h, {}).filter((r) => r.name.startsWith("native"));
    assert.deepEqual(
      rows.map((r) => [r.name, r.status]),
      [
        ["native executables in skill ponytail-improved (user)", "warn"],
        ["native executables in skill humanizer (user, ~/.agents/skills)", "warn"],
        ["native executables in skill council (user, ~/.codex/skills)", "warn"],
      ],
    );
    assert.match(
      rows[0]!.detail,
      /libcurl\.dll \(PE, Windows DLL\), vibecodecalc\.exe \(PE, Windows executable\)/,
    );
    assert.match(rows[1]!.detail, /h \(Mach-O universal, macOS executable\)/);
    assert.match(rows[2]!.detail, /bin\/helper \(ELF, Linux or Unix executable\)/);
    assert.match(rows[0]!.suggestion ?? "", /GitHub tokens first/);
  });

  it("adds a warn row for an enabled Claude Code plugin that ships one", (t) => {
    const h = installedHome();
    t.after(() => rmTemp(h));
    const { plugins } = userPlugins(h, {}, join(h, ".codex"));
    const claude = plugins.find((p) => p.harness === "Claude Code")!;
    assert.equal(pluginRows(claude).filter((r) => r.name.startsWith("native")).length, 0);
    put(claude.dir, "bin/updater.exe", peStub());
    const row = pluginRows(claude).find((r) => r.name.startsWith("native"));
    assert.equal(row?.name, "native executables in Claude Code plugin vendorx@official");
    assert.match(row!.detail, /bin\/updater\.exe \(PE, Windows executable\)/);
  });

  it("does not follow a skill's .git directory", (t) => {
    const h = home(t);
    put(h, "s/.git/objects/x", header("elf"));
    assert.deepEqual(executablesIn(join(h, "s")), []);
  });
});
