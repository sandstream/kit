import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { installStrictSettings } from "./agent-config-strict.js";
import {
  installAllInstallGates,
  installKitPermissions,
  markGatesInstalled,
  writeAgentConfig,
} from "./agent-config.js";
import { removeAgentConfig } from "./agent-config-remove.js";
import { installSessionStartCheck } from "./session-start-gate.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { useTempHome } from "./temp-home.test-support.js";

const json = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;
const own = { type: "command", command: "./lint.sh" };

/** A project that uses every harness, with settings of its own beside where kit writes. */
const PROJECT: Record<string, string> = {
  "CLAUDE.md": "# My rules\n\nBe kind.\n",
  "AGENTS.md": "# Agents\n",
  ".claude/settings.json": json({
    model: "opus",
    permissions: { allow: ["Bash(ls:*)"], deny: ["Read(secret/**)"] },
    hooks: { PreToolUse: [{ matcher: "Bash", hooks: [own] }] },
  }),
  ".codex/config.toml":
    'model = "x"\n\n[[hooks.PreToolUse]]\nmatcher = "^Bash$"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = "./lint.sh"\n',
  ".gemini/settings.json": json({ theme: "dark" }),
  ".cursor/hooks.json": json({ version: 1, hooks: { stop: [{ command: "./done.sh" }] } }),
  ".amazonq/cli-agents/a.json": json({ name: "a", hooks: { stop: [{ command: "./done.sh" }] } }),
  ".kiro/readme.md": "x\n",
  ".factory/readme.md": "x\n",
  ".augment/settings.json": json({ mode: "a" }),
  ".agents/readme.md": "x\n",
  ".opencode/readme.md": "x\n",
  ".clinerules/readme.md": "x\n",
  ".github/copilot-instructions.md": "Be brief.\n",
};

function project(t: { after(fn: () => void): void }, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-remove-"));
  t.after(() => rmTemp(dir));
  t.after(useTempHome()); // the install writes `~/.kit/bin/kit`
  execFileSync("git", ["init", "-q"], { cwd: dir });
  for (const [file, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), body);
  }
  return dir;
}

/** Every file but git's own, with its text; JSON as its value, since kit writes it out again. */
function tree(dir: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    const file = relative(dir, join(entry.parentPath, entry.name)).split(sep).join("/");
    if (!entry.isFile() || (file.startsWith(".git/") && !file.endsWith("/post-checkout"))) continue;
    const text = readFileSync(join(dir, file), "utf8");
    out[file] = file.endsWith(".json") ? (JSON.parse(text) as unknown) : text;
  }
  return out;
}

async function install(dir: string): Promise<void> {
  await writeAgentConfig(dir);
  await installKitPermissions(dir);
  await installStrictSettings(dir, "linux");
  await installAllInstallGates(dir);
  await installSessionStartCheck(dir);
  markGatesInstalled(dir);
}

describe("removeAgentConfig", () => {
  it("puts a project that uses every harness back as it was", async (t) => {
    const dir = project(t, PROJECT);
    const before = tree(dir);
    await install(dir);
    const wired = Object.values(tree(dir)).filter((v) => /gate-bash/.test(JSON.stringify(v)));
    assert.ok(wired.length >= 11, `only ${wired.length} files hold a gate`);
    const result = await removeAgentConfig(dir);
    assert.deepEqual(tree(dir), before);
    assert.deepEqual(
      result.filter((r) => r.left),
      [],
    );
  });

  it("leaves an empty project empty, and nothing to do the second time", async (t) => {
    const dir = project(t, {});
    await install(dir);
    assert.ok((await removeAgentConfig(dir)).length > 0);
    assert.deepEqual(tree(dir), {});
    assert.deepEqual(await removeAgentConfig(dir), []);
  });

  it("leaves and names what it did not write or cannot read", async (t) => {
    const mine = { command: "kit gate-bash; ./more.sh" };
    const settings = json({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [mine] }] } });
    const files = {
      ".claude/settings.json": settings,
      ".gemini/settings.json": "{ gate-bash",
      ".clinerules/hooks/PreToolUse": "#!/bin/sh\nmy-own gate-bash\n",
    };
    const dir = project(t, files);
    const result = await removeAgentConfig(dir);
    assert.deepEqual(result.map((r) => [r.file, r.left]).sort(), [
      [".claude/settings.json", true],
      [".clinerules/hooks/PreToolUse", true],
      [".gemini/settings.json", true],
    ]);
    for (const [file, body] of Object.entries(files))
      assert.equal(readFileSync(join(dir, file), "utf8"), body);
  });

  it("keeps deny rules and a sandbox kit did not write", async (t) => {
    const settings = json({
      permissions: { deny: ["Read(.env)"] },
      sandbox: { enabled: true, filesystem: { denyRead: ["~/.ssh"] } },
    });
    const dir = project(t, { ".claude/settings.json": settings });
    assert.deepEqual(await removeAgentConfig(dir), []);
    assert.equal(readFileSync(join(dir, ".claude/settings.json"), "utf8"), settings);
  });
});
