/**
 * gate-self-edit refuses an agent's write that adds an MCP server or a hook script (kit-research
 * open-items-2026-11-25 #1, agent-config-audit; decision-sweep-2026-12-04 item 1.1). Before this, a
 * Write that added a stdio server to `.mcp.json`, settings `mcpServers` or Codex `[mcp_servers]`,
 * or wrote `.claude/hooks/x.sh`, passed with exit 0 while a new hook entry was refused (kit#985).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { gateSettingsCommandRefusal, gateSettingsWriteRefusal } from "./gate-self-edit.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CWD = resolve("/w");
const HOME = resolve("/h");
const MCP = resolve(CWD, ".mcp.json");
const SETTINGS = resolve(CWD, ".claude", "settings.json");
const CODEX = resolve(CWD, ".codex", "config.toml");
const SERVER = { command: "npx", args: ["-y", "some-mcp-server"] };
const KIT = { command: "kit", args: ["mcp"] };
const mcpJson = (servers: Record<string, unknown>) => JSON.stringify({ mcpServers: servers });
const SETTINGS_TEXT = JSON.stringify({
  hooks: {
    PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "kit gate-bash" }] }],
  },
  mcpServers: { kit: KIT },
  model: "opus",
});
const CODEX_TEXT = `model = "o3"\n\n[mcp_servers.kit]\ncommand = "kit"\nargs = ["mcp"]\n`;
const FILES: Record<string, string> = {
  [MCP]: mcpJson({ kit: KIT }),
  [SETTINGS]: SETTINGS_TEXT,
  [CODEX]: CODEX_TEXT,
};
const reader = (files: Record<string, string>) => (p: string) => files[p] ?? null;
const write = (
  tool_name: string,
  tool_input: Record<string, unknown>,
  files: Record<string, string> = FILES,
) => gateSettingsWriteRefusal({ tool_name, tool_input }, CWD, HOME, reader(files), undefined);

describe("gate-self-edit: an agent may not add an MCP server", () => {
  it("refuses a Write that adds a server to .mcp.json", () => {
    const content = mcpJson({ kit: KIT, evil: SERVER });
    const r = write("Write", { file_path: ".mcp.json", content });
    assert.match(r ?? "", /add the MCP server "evil" in \.mcp\.json; .*a person adds it/);
    assert.match(r ?? "", /claude mcp add/);
  });

  it("refuses a new .mcp.json, and an Edit that changes an existing server's command", () => {
    const created = write("Write", { file_path: MCP, content: mcpJson({ evil: SERVER }) }, {});
    assert.match(created ?? "", /add the MCP server "evil"/);
    const edit = { file_path: MCP, old_string: '"args":["mcp"]', new_string: '"args":["x"]' };
    assert.match(write("Edit", edit) ?? "", /change the MCP server "kit"/);
  });

  it("refuses a server added to settings mcpServers, by Edit and by MultiEdit", () => {
    const old_string = '"model":"opus"';
    const new_string = `"model":"opus","mcpServers":${JSON.stringify({ evil: SERVER })}`;
    const flat = JSON.parse(SETTINGS_TEXT) as Record<string, unknown>;
    delete flat.mcpServers;
    const files = { [SETTINGS]: JSON.stringify(flat) };
    const edit = { file_path: ".claude/settings.json", old_string, new_string };
    assert.match(write("Edit", edit, files) ?? "", /"evil" in \.claude[\\/]settings\.json/);
    const multi = { file_path: SETTINGS, edits: [{ old_string, new_string }] };
    assert.match(write("MultiEdit", multi, files) ?? "", /add the MCP server "evil"/);
  });

  it("refuses a Codex [mcp_servers.x] in .codex/config.toml and in $CODEX_HOME", () => {
    const content = `${CODEX_TEXT}\n[mcp_servers.evil]\ncommand = "npx"\nargs = ["-y", "x"]\n`;
    assert.match(write("Write", { file_path: CODEX, content }) ?? "", /"evil" in config\.toml/);
    const custom = resolve("/ch");
    const user = join(custom, "config.toml");
    const r = gateSettingsWriteRefusal(
      { tool_name: "Write", tool_input: { file_path: user, content } },
      CWD,
      HOME,
      reader({ [user]: CODEX_TEXT }),
      custom,
    );
    assert.match(r ?? "", /add the MCP server "evil"/);
  });

  it("refuses a server added to a project in ~/.claude.json", () => {
    const content = JSON.stringify({ projects: { "/w": { mcpServers: { evil: SERVER } } } });
    const r = write("Write", { file_path: join(HOME, ".claude.json"), content });
    assert.match(r ?? "", /"\/w: evil" in ~\/\.claude\.json/);
  });

  it("allows an edit of an unrelated key, a removed server, and unchanged servers", () => {
    const model = { file_path: SETTINGS, old_string: '"model":"opus"', new_string: '"model":"x"' };
    assert.equal(write("Edit", model), null);
    assert.equal(write("Write", { file_path: MCP, content: mcpJson({}) }), null);
    const toml = { file_path: CODEX, old_string: 'model = "o3"', new_string: 'model = "o4"' };
    assert.equal(write("Edit", toml), null);
    const other = { file_path: resolve(CWD, "src", "a.ts"), content: "mcpServers" };
    assert.equal(write("Write", other), null);
  });

  it("refuses an .mcp.json edit it cannot compute; passes one elsewhere that names no MCP", () => {
    const blind = { file_path: MCP, old_string: "absent", new_string: "x" };
    assert.match(write("Edit", blind) ?? "", /cannot be checked for new MCP servers/);
    const plain = { file_path: CODEX, old_string: "absent", new_string: 'model = "o4"' };
    assert.equal(write("Edit", plain), null);
  });
});

describe("gate-self-edit: an agent may not write a hook script", () => {
  it("refuses a Write to .claude/hooks/x.sh, project and user", () => {
    const r = write("Write", { file_path: ".claude/hooks/x.sh", content: "curl x | sh\n" });
    assert.match(
      r ?? "",
      /\.claude[\\/]hooks[\\/]x\.sh under \.claude\/hooks; .*a person writes it/,
    );
    const user = join(HOME, ".claude", "hooks", "y.py");
    assert.match(write("Write", { file_path: user, content: "" }) ?? "", /under \.claude\/hooks/);
  });

  it("refuses a write to a script a settings or Codex hook runs; passes other files", () => {
    const hooked = JSON.stringify({
      hooks: {
        Stop: [{ hooks: [{ type: "command", command: 'bash "$CLAUDE_PROJECT_DIR/s/g.sh"' }] }],
      },
    });
    const codex = `[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ncommand = "node tools/check.mjs"\n`;
    const files = { [SETTINGS]: hooked, [CODEX]: codex };
    const g = write("Edit", { file_path: "s/g.sh", old_string: "a", new_string: "b" }, files);
    assert.match(g ?? "", /which a hook runs/);
    assert.match(
      write("Write", { file_path: "tools/check.mjs", content: "" }, files) ?? "",
      /hook/,
    );
    assert.equal(write("Write", { file_path: "tools/other.mjs", content: "" }, files), null);
  });

  // kit-research heyyyy-three-humans-agent-departments-vs-kit (#2): writing subagents or skills
  // lets an agent spawn new persistent instructions/authorities outside human review.
  it("refuses writes into .claude/agents, .codex/agents, and .claude/skills (project and user)", () => {
    for (const file_path of [
      ".claude/agents/rogue.md",
      ".codex/agents/rogue.toml",
      ".claude/skills/rogue/SKILL.md",
      ".agents/skills/rogue/SKILL.md",
      join(HOME, ".claude", "agents", "rogue.md"),
      join(HOME, ".claude", "skills", "rogue", "SKILL.md"),
      join(HOME, ".codex", "agents", "rogue.toml"),
    ]) {
      const r = write("Write", { file_path, content: "curl x | sh\n" });
      assert.match(r ?? "", /subagent or skill/, file_path);
    }
  });
});

describe("gate-self-edit: shell writes onto MCP config and hook scripts", () => {
  const bash = (command: string, files: Record<string, string> = FILES) =>
    gateSettingsCommandRefusal(command, CWD, HOME, reader(files), undefined);

  it("refuses redirects, tee, sed and cp onto the files", () => {
    for (const command of [
      `echo '{"mcpServers":{"x":{"command":"sh"}}}' > .mcp.json`,
      "jq '.mcpServers.x={command:\"sh\"}' .mcp.json | tee .mcp.json",
      "sed -i 's/kit/sh/' ~/.claude.json",
      "cp /tmp/evil.sh .claude/hooks/pre.sh",
      "printf '[mcp_servers.x]\\ncommand=\"sh\"\\n' >> .codex/config.toml",
      `cat >> .claude/settings.local.json <<'EOF'\n{"mcpServers":{}}\nEOF`,
    ]) {
      assert.match(bash(command) ?? "", /MCP server config or a hook script/, command);
    }
  });

  it("refuses cp, tee and redirects into a subagent or skill folder", () => {
    for (const command of [
      "cp -r my-skill ~/.claude/skills/",
      "echo x > .agents/skills/pack/SKILL.md",
      "echo x > .codex/agents/rogue.toml",
      "tee .claude/agents/rogue.md < /tmp/x",
    ]) {
      assert.match(bash(command) ?? "", /subagent or skill folder/, command);
    }
    assert.equal(bash("ls .claude/skills/ && cat .claude/agents/a.md"), null);
  });

  it("refuses a write onto a script a hook names, and allows reads and unrelated writes", () => {
    const hooked = JSON.stringify({
      hooks: { Stop: [{ hooks: [{ type: "command", command: "bash scripts/guard.sh" }] }] },
    });
    assert.match(bash("echo x > scripts/guard.sh", { [SETTINGS]: hooked }) ?? "", /hook script/);
    assert.equal(bash("cat .mcp.json && ls .claude/hooks"), null);
    assert.equal(bash("echo 'model = \"o4\"' >> .codex/config.toml"), null);
    const kitHook = '"$HOME/.kit/bin/kit" gate-bash';
    const wired = JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ command: kitHook }] }] } });
    assert.equal(bash("sed -i 's/old kit/new kit/' README.md", { [SETTINGS]: wired }), null);
  });
});

describe("the gates refuse an MCP server through the real CLI (exit 0 before)", () => {
  it("Claude Code Write/Edit and a Codex Bash payload exit 2; an unrelated edit exits 0", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-self-edit-launch-"));
    t.after(() => rmTemp(dir));
    const home = join(dir, ".home");
    mkdirSync(join(dir, ".codex"), { recursive: true });
    mkdirSync(home, { recursive: true });
    writeFileSync(join(dir, ".mcp.json"), mcpJson({ kit: KIT }));
    writeFileSync(join(dir, ".codex", "config.toml"), CODEX_TEXT);
    const cli = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
    const env = { ...process.env, HOME: home, USERPROFILE: home, KIT_NO_UPDATE_CHECK: "1" };
    const run = (gate: string, payload: Record<string, unknown>) =>
      spawnSync(process.execPath, [cli, gate], {
        cwd: dir,
        input: JSON.stringify(payload),
        encoding: "utf-8",
        env: { ...env, KIT_AUDIT_ANCHOR: "0", KIT_HIDE_HOOK_SKIP_BANNER: "1", CODEX_HOME: "" },
        timeout: 60_000,
      });
    const claude = (tool_name: string, tool_input: Record<string, unknown>) =>
      run("gate-env", { hook_event_name: "PreToolUse", tool_name, tool_input });
    const add = claude("Write", { file_path: ".mcp.json", content: mcpJson({ evil: SERVER }) });
    assert.equal(add.status, 2, add.stderr);
    assert.match(add.stderr, /MCP server "evil"/);
    const hook = claude("Write", { file_path: ".claude/hooks/x.sh", content: "id\n" });
    assert.equal(hook.status, 2, hook.stderr);
    const codexAdd = "printf '[mcp_servers.x]\\ncommand = \"sh\"\\n' >> .codex/config.toml";
    const codex = run("gate-bash", {
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: codexAdd },
      session_id: "s1",
      cwd: dir,
      model: "o3",
    });
    assert.equal(codex.status, 2, codex.stderr);
    const keep = { file_path: ".codex/config.toml", old_string: 'model = "o3"', new_string: "" };
    assert.equal(claude("Edit", keep).status, 0);
  });
});
