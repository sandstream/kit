import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join, resolve } from "node:path";
import { removedWithFolder, unwrappedWords } from "./gate-self-edit-folder.js";
import { gateSettingsCommandRefusal } from "./gate-self-edit.js";

const cwd = resolve("/repo");
const home = resolve("/home/dev");
const settings = join(cwd, ".claude", "settings.json");
const codex = join(cwd, ".codex", "config.toml");
const removes = (...segments: string[]) =>
  removedWithFolder(segments, [settings, codex], { cwd, home });

describe("removedWithFolder", () => {
  for (const command of [
    "rm -rf .claude",
    "rm -rf .claude/",
    "rm -r ./.claude",
    'rm -rf "$PWD/.claude"',
    "rm -rf old .claude",
    "sudo rm -rf .claude",
    "timeout 5 rm -rf .claude",
    "nice -n 5 rm -rf .claude",
    "mv .claude old",
    "git rm -r .claude",
    "git mv .claude old",
    "find .claude -delete",
    "find .claude -type f -exec rm {} +",
    "rm .claude/*",
    "rm .claude/set*",
    "Remove-Item -Recurse .claude",
  ])
    it(`sees that kit's settings go: ${command}`, () => assert.equal(removes(command), settings));

  it("sees the Codex folder, and a folder reached through cd", () => {
    assert.equal(removes("rm -rf .codex"), codex);
    assert.equal(removes("cd src", "rm -rf ../.claude"), settings);
  });

  for (const segments of [
    ["rm -rf .claude/skills"],
    ["rm .claude/*.log"],
    ["rm -rf /tmp/x/.claude"],
    ['rm -rf "$TMP/.claude"'],
    ["cd sub", "rm -rf .claude"],
    ["cd $DIR", "rm -rf .claude"],
    ["mv old .claude"],
    ["cp -r .claude /tmp/bk"],
    ["ls .claude"],
    ["git add .claude"],
    ["find .claude -name '*.log' -delete"],
    ["find .claude -type f"],
    ['echo "rm -rf .claude"'],
    ["rm 'unclosed"],
  ])
    it(`leaves alone: ${segments.join(" && ")}`, () => assert.equal(removes(...segments), null));

  it("reads a command past its variables and wrappers", () => {
    assert.deepEqual(unwrappedWords("A=1 timeout 5 rm -f x"), ["rm", "-f", "x"]);
    assert.equal(unwrappedWords("rm 'x"), null);
  });
});

describe("gate-bash and the folder that holds kit's gates", () => {
  const wired = JSON.stringify({
    hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ command: "kit gate-bash" }] }] },
  });
  const refusal = (command: string, text: string | null = wired) =>
    gateSettingsCommandRefusal(command, cwd, home, (p) => (p === settings ? text : null), "");

  it("refuses to remove it, also after another command", () => {
    assert.match(refusal("rm -rf .claude") ?? "", /removes \.claude\/settings\.json/);
    assert.ok(refusal("rm -f CLAUDE.md && rm -rf .claude"));
  });

  it("refuses a settings file changed through a wrapper, and allows reading it", () => {
    assert.ok(refusal("timeout 5 rm .claude/settings.json"));
    assert.ok(refusal("timeout 5 sed -i '/gate-bash/d' .claude/settings.json"));
    assert.equal(refusal("timeout 5 sed -n '1,5p' .claude/settings.json"), null);
  });

  it("does not guard a folder that holds no kit gate", () => {
    assert.equal(refusal("rm -rf .claude", "{}"), null);
    assert.equal(refusal("rm -rf .claude", null), null);
  });
});
