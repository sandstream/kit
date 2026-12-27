/**
 * The hourly cap on agent starts, which holds in a project that set nothing (kit-research
 * decision-sweep-2026-12-21, B346): a loop of `claude -p` in Bash passed gate-bash uncounted.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installLimitsGate } from "./agent-config.js";
import { agentRateRefusal } from "./agent-start-rate.js";
import {
  DEFAULT_CHILD_AGENTS_PER_HOUR,
  decideAgentRate,
  readSessionState,
  sessionLimitsFromConfig,
  sessionStatePath,
  writeSessionState,
} from "./session-limits.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");
const NOW = new Date("2026-12-24T12:00:00Z");
const ago = (minutes: number) => NOW.getTime() - minutes * 60_000;
const many = (n: number, minutes: number) =>
  Array.from({ length: n }, (_, i) => ({ at: ago(minutes), call: `id:${i}` }));

function temp(t: { after(fn: () => void): void }): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-rate-"));
  t.after(() => rmTemp(dir));
  return dir;
}

describe("the hourly cap on agent starts", () => {
  it("has a default, which .kit.toml replaces", () => {
    assert.equal(sessionLimitsFromConfig().maxChildAgentsPerHour, DEFAULT_CHILD_AGENTS_PER_HOUR);
    const set = sessionLimitsFromConfig({ max_child_agents_per_hour: 3 });
    assert.equal(set.maxChildAgentsPerHour, 3);
  });

  it("refuses at the limit, forgets starts older than an hour, counts one call once", () => {
    assert.ok("refuse" in decideAgentRate(3, many(3, 59), "id:new", 1, NOW));
    assert.deepEqual(decideAgentRate(3, many(3, 61), "id:new", 1, NOW), {
      starts: [{ at: NOW.getTime(), call: "id:new" }],
    });
    assert.deepEqual(decideAgentRate(3, many(3, 5), "id:2", 1, NOW), { starts: many(3, 5) });
    // Without a tool_use_id the key is a fingerprint, which a loop repeats: it counts each time.
    const same = [{ at: ago(1), call: "fp:a" }];
    const again = decideAgentRate(3, same, "fp:a", 1, NOW);
    assert.equal("starts" in again && again.starts.length, 2);
  });

  it("counts agent CLIs in a shell command, and nothing else", async (t) => {
    const home = temp(t);
    const call = (id: string, command: string) =>
      agentRateRefusal({ session_id: "s", tool_use_id: id }, [command], home, NOW);
    assert.equal(await call("1", "npm test"), null);
    assert.equal(existsSync(sessionStatePath(home, "s")), false);
    assert.equal(await call("2", "for i in 1 2 3; do claude -p hi & done"), null);
    assert.equal(readSessionState(sessionStatePath(home, "s"))?.agentStarts?.length, 1);
    const full = { start: NOW.toISOString(), calls: 7, agents: 0, agentStarts: many(100, 5) };
    writeSessionState(sessionStatePath(home, "s"), full);
    assert.match((await call("x", "codex exec hi")) ?? "", /100 agents in the last hour/);
    assert.equal(await call("y", "npm test"), null);
  });
});

describe("the cap through the gates", () => {
  const setup = (t: { after(fn: () => void): void }) => {
    const home = temp(t);
    writeSessionState(sessionStatePath(home, "s"), {
      start: new Date().toISOString(),
      calls: 0,
      agents: 0,
      agentStarts: many(100, 0).map((s) => ({ ...s, at: Date.now() })),
    });
    return (gate: string, tool_name: string, tool_input: object) =>
      spawnSync(process.execPath, [CLI, gate], {
        cwd: home,
        input: JSON.stringify({ session_id: "s", tool_use_id: "new", tool_name, tool_input }),
        encoding: "utf8",
        env: { ...process.env, HOME: home, USERPROFILE: home, KIT_NON_INTERACTIVE: "1" },
      });
  };

  it("refuses the 101st agent in both gates, and other tools still run", (t) => {
    const run = setup(t);
    const agent = run("gate-limits", "Agent", { prompt: "hi" });
    assert.equal(agent.status, 2, agent.stderr);
    assert.match(agent.stderr, /limit 100, max_child_agents_per_hour/);
    const cli = run("gate-bash", "Bash", { command: "claude -p hi" });
    assert.equal(cli.status, 2, cli.stderr);
    assert.match(cli.stderr, /100 agents in the last hour/);
    assert.equal(run("gate-bash", "Bash", { command: "ls" }).status, 0);
  });
});

describe("installing the cap", () => {
  it("wires the agent tools by default, and --limits-gate widens that to every tool", async (t) => {
    const cwd = temp(t);
    mkdirSync(join(cwd, ".claude"));
    const matchers = (file: string) =>
      (
        JSON.parse(readFileSync(join(cwd, file), "utf8")) as {
          hooks: { PreToolUse: { matcher: string }[] };
        }
      ).hooks.PreToolUse.map((g) => g.matcher);
    const { file } = await installLimitsGate(cwd);
    assert.deepEqual(matchers(file), ["Task|Agent|Workflow"]);
    await installLimitsGate(cwd, { all: true });
    assert.deepEqual(matchers(file), ["*"]);
    await installLimitsGate(cwd); // a plain run never narrows it again
    assert.deepEqual(matchers(file), ["*"]);
  });

  it("wires every tool without a flag when .kit.toml sets a limit that needs it", async (t) => {
    const wiredFor = async (limit: string) => {
      const cwd = temp(t);
      mkdirSync(join(cwd, ".claude"));
      writeFileSync(join(cwd, ".kit.toml"), `[governance.agent]\n${limit}\n`);
      const { file } = await installLimitsGate(cwd);
      const settings = JSON.parse(readFileSync(join(cwd, file), "utf8")) as {
        hooks: { PreToolUse: { matcher: string }[] };
      };
      return settings.hooks.PreToolUse.map((g) => g.matcher);
    };
    for (const limit of [
      "max_consecutive_denies = 3",
      "max_repeated_calls = 5",
      "max_session_minutes = 120",
      "max_tool_calls_per_session = 500",
    ])
      assert.deepEqual(await wiredFor(limit), ["*"], limit);
    // The agent limits need only the agent tools.
    for (const limit of ["max_child_agents = 4", "max_child_agents_per_hour = 50"])
      assert.deepEqual(await wiredFor(limit), ["Task|Agent|Workflow"], limit);
  });
});
