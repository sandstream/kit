import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { installInstallGate, installInstallGateCodex } from "./agent-config.js";
import {
  addCodexMcpGate,
  addMcpGateGroups,
  claudeMcpGateWired,
  MCP_GATE_MATCHER,
  mcpGateLivenessDetail,
  withCodexMcpGate,
} from "./agent-config-mcp-gate.js";
import { codexMatcherSelects } from "./agent-config-codex-egress.js";
import { checkCodexHookTrust, codexKitHooks } from "./codex-hook-trust.js";
import { matcherSelects } from "./gate-bash-matcher.js";
import { kitSubcommandInvocation } from "./kit-gate-command.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

type Group = { matcher?: string; hooks: { command: string; onFailure?: string }[] };

function project(t: TestContext, folder: ".claude" | ".codex"): { dir: string; home: string } {
  const dir = mkdtempSync(join(tmpdir(), "kit-mcp-gate-"));
  const home = mkdtempSync(join(tmpdir(), "kit-mcp-gate-home-"));
  // The hook command depends on ~/.kit/bin/kit, which another test file may write at the same time.
  const real = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  Object.assign(process.env, { HOME: home, USERPROFILE: home });
  t.after(() => {
    for (const [name, value] of Object.entries(real))
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    [dir, home].forEach((d) => rmTemp(d));
  });
  mkdirSync(join(dir, folder));
  return { dir, home };
}
const settings = (dir: string) => join(dir, ".claude", "settings.json");
const groupsOf = (dir: string) =>
  JSON.parse(readFileSync(settings(dir), "utf8")).hooks.PreToolUse as Group[];
const write = (dir: string, groups: Group[]) =>
  writeFileSync(settings(dir), JSON.stringify({ hooks: { PreToolUse: groups } }));
const isMcp = (g: Group) => g.hooks.some((h) => h.command.endsWith("gate-mcp"));

describe("gate-mcp: the matcher", () => {
  it("selects every MCP tool and nothing else, in Claude Code and in Codex", () => {
    for (const selects of [matcherSelects, codexMatcherSelects]) {
      for (const tool of ["mcp__a__b", "mcp__plugin_p_s__t", "mcp__x-1__Get"])
        assert.equal(selects(MCP_GATE_MATCHER, tool), true, tool);
      for (const tool of ["Bash", "WebFetch", "apply_patch", "my_mcp__a__b"])
        assert.equal(selects(MCP_GATE_MATCHER, tool), false, tool);
    }
  });
});

describe("gate-mcp: Claude Code settings", () => {
  it("is written with gate-bash, failing closed, and added to an install without it", async (t) => {
    const { dir, home } = project(t, ".claude");
    await installInstallGate(dir);
    const fresh = groupsOf(dir).filter(isMcp);
    assert.equal(fresh.length, 1);
    assert.equal(fresh[0]!.matcher, MCP_GATE_MATCHER);
    assert.equal(fresh[0]!.hooks[0]!.command, kitSubcommandInvocation("gate-mcp"));
    assert.equal(fresh[0]!.hooks[0]!.onFailure, "block");
    assert.equal(mcpGateLivenessDetail(dir, true, home, {}), null);

    const mine: Group = { matcher: "mcp__mine__.*", hooks: [{ command: "/opt/mine.sh" }] };
    write(dir, [...groupsOf(dir).filter((g) => !isMcp(g)), mine]);
    assert.match(mcpGateLivenessDetail(dir, true, home, {}) ?? "", /Run: kit agent-config$/);
    assert.equal((await installInstallGate(dir)).action, "updated");
    assert.equal(groupsOf(dir).filter(isMcp).length, 1);
    assert.ok(groupsOf(dir).some((g) => g.hooks[0]!.command === "/opt/mine.sh"));
    assert.equal((await installInstallGate(dir)).action, "unchanged");
  });

  it("refreshes a stale command, and covers what a narrowed matcher misses", () => {
    const old = { type: "command", command: "/old/kit gate-mcp" };
    const groups = [{ matcher: "mcp__github__.*", hooks: [old] }];
    const bash = { type: "command", command: '"/new/kit" gate-bash', onFailure: "block" };
    assert.equal(addMcpGateGroups(groups, bash), true);
    assert.equal(groups[0]!.hooks[0]!.command, '"/new/kit" gate-mcp');
    assert.ok(groups.some((g) => g.matcher === MCP_GATE_MATCHER));
    assert.equal(addMcpGateGroups(groups, bash), false);
  });

  it("counts the user's settings, and names --user when only they hold the gates", (t) => {
    const { dir, home } = project(t, ".claude");
    mkdirSync(join(home, ".claude"));
    const bash = { matcher: "Bash|PowerShell", hooks: [{ command: "/k/kit gate-bash" }] };
    write(home, [bash]);
    assert.match(mcpGateLivenessDetail(dir, true, home, {}) ?? "", /kit agent-config --user$/);
    write(home, [bash, { matcher: "*", hooks: [{ command: "/k/kit gate-mcp" }] }]);
    assert.equal(claudeMcpGateWired(dir, home), true);
    assert.equal(mcpGateLivenessDetail(dir, true, home, {}), null);
    assert.equal(mcpGateLivenessDetail(dir, false, dir, {}), null, "no gate-bash: no claim");
  });
});

describe("gate-mcp: Codex config", () => {
  const read = (dir: string) => readFileSync(join(dir, ".codex", "config.toml"), "utf8");

  it("is a block of its own, appended, so trusted hooks keep their index and hash", async (t) => {
    const { dir, home } = project(t, ".codex");
    await installInstallGateCodex(dir);
    const full = read(dir);
    const before = full.slice(0, full.lastIndexOf("\n[[hooks.PreToolUse]]"));
    assert.equal(
      codexKitHooks(before).some((h) => h.gate === "gate-mcp"),
      false,
    );
    writeFileSync(join(dir, ".codex", "config.toml"), before);
    assert.match(mcpGateLivenessDetail(dir, false, home, {}) ?? "", /in \.codex\/config\.toml/);
    assert.equal((await installInstallGateCodex(dir)).action, "updated");
    const hooks = codexKitHooks(read(dir));
    assert.deepEqual(hooks.slice(0, 2), codexKitHooks(before));
    assert.equal(hooks[2]?.gate, "gate-mcp");
    assert.equal(hooks[2]?.matcher, MCP_GATE_MATCHER);
    assert.equal(mcpGateLivenessDetail(dir, false, home, {}), null);
    assert.equal((await installInstallGateCodex(dir)).action, "unchanged");
    const [row] = checkCodexHookTrust(dir, home, {});
    assert.match(row?.detail ?? "", /MCP tool calls go unchecked until kit's gate-mcp hook runs/);
  });

  it("leaves a look-alike command alone, and reports a config it cannot extend", async (t) => {
    const { dir } = project(t, ".codex");
    const theirs = `[[hooks.PreToolUse]]\nmatcher = "^mcp__"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '/tmp/x gate-mcp'\n`;
    const next = withCodexMcpGate(theirs);
    assert.ok(next.startsWith(theirs));
    assert.equal(codexKitHooks(next).length, 1);
    const file = ".codex/config.toml";
    writeFileSync(join(dir, file), "hooks = { PreToolUse = [] }\n");
    const r = await addCodexMcpGate(dir, { file, action: "unchanged" });
    assert.equal(r.action, "failed");
    assert.equal(read(dir), "hooks = { PreToolUse = [] }\n");
  });
});
