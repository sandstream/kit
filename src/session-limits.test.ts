import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  childAgentStarts,
  decideSessionLimits,
  hasLimits,
  readSessionState,
  sessionStatePath,
  writeSessionState,
  type SessionState,
} from "./session-limits.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { installLimitsGate } from "./agent-config.js";

const T0 = new Date("2026-01-01T00:00:00Z");
const at = (minutes: number) => new Date(T0.getTime() + minutes * 60_000);
const fresh: SessionState = { start: T0.toISOString(), calls: 0, agents: 0 };

describe("decideSessionLimits", () => {
  it("counts a call, and a Task/Agent call as a child agent", () => {
    const r = decideSessionLimits({ maxToolCalls: 10 }, null, "Agent", T0);
    assert.deepEqual(r, { next: { start: T0.toISOString(), calls: 1, agents: 1 } });
  });

  it("refuses once the tool-call limit is reached", () => {
    const r = decideSessionLimits({ maxToolCalls: 2 }, { ...fresh, calls: 2 }, "Bash", T0);
    assert.ok("refuse" in r && /2 tool calls \(limit 2\)/.test(r.refuse));
  });

  it("refuses once the session has run its minutes", () => {
    assert.ok("next" in decideSessionLimits({ maxSessionMinutes: 30 }, fresh, "Read", at(29)));
    assert.ok("refuse" in decideSessionLimits({ maxSessionMinutes: 30 }, fresh, "Read", at(30)));
  });

  it("refuses another child agent at the limit, but not another plain call", () => {
    const state = { ...fresh, agents: 2 };
    assert.ok("refuse" in decideSessionLimits({ maxChildAgents: 2 }, state, "Task", T0));
    assert.ok("next" in decideSessionLimits({ maxChildAgents: 2 }, state, "Bash", T0));
  });

  it("no limit set means nothing to enforce", () => {
    assert.equal(hasLimits({}), false);
    assert.equal(hasLimits({ maxChildAgents: 0 }), true);
  });

  it("refuses a headless claude run in Bash at the child-agent limit", () => {
    const state = { ...fresh, agents: 1 };
    const input = { command: "claude -p 'fix the tests'" };
    assert.ok("refuse" in decideSessionLimits({ maxChildAgents: 1 }, state, "Bash", T0, input));
    const ok = decideSessionLimits({ maxChildAgents: 2 }, state, "Bash", T0, input);
    assert.ok("next" in ok && ok.next.agents === 2);
  });
});

const bash = (command: string) => childAgentStarts("Bash", { command });

describe("childAgentStarts", () => {
  it("counts Task, Agent and Workflow as one agent each", () => {
    for (const tool of ["Task", "Agent", "Workflow"]) assert.equal(childAgentStarts(tool), 1);
  });

  it("counts claude -p and claude --print in Bash", () => {
    assert.equal(bash("claude -p 'summarise the diff'"), 1);
    assert.equal(bash("claude --print --model x 'go'"), 1);
  });

  it("counts codex exec and its alias e in Bash", () => {
    assert.equal(bash("codex exec 'add a test'"), 1);
    assert.equal(bash("codex -m o4 exec --json 'go'"), 1);
    assert.equal(bash("codex e 'go'"), 1);
  });

  it("counts every other agent CLI run, with any option spelling", () => {
    for (const c of ["gemini -p 'go'", "opencode run 'go'", "droid exec 'go'", "t3 thread start"]) {
      assert.equal(bash(c), 1, c);
    }
    assert.equal(bash("claude --print=x"), 1);
    assert.equal(bash("claude -pc 'go'"), 1);
    assert.equal(bash("claude -p mcp"), 1);
    assert.equal(bash("codex -c k=v login"), 1);
  });

  it("skips a management word only for its own CLI, and only with no prompt after it", () => {
    assert.equal(bash("claude login"), 1);
    assert.equal(bash("gemini status"), 1);
    assert.equal(bash("claude doctor fix the build"), 1);
    assert.equal(bash("codex login now please"), 1);
  });

  it("reads through carriers: sh -c, npx, a full path, a pipeline, ssh, docker exec", () => {
    assert.equal(bash("sh -c \"claude -p 'go'\""), 1);
    assert.equal(bash("npx -y @openai/codex exec 'go'"), 1);
    assert.equal(bash("/usr/local/bin/claude --print go"), 1);
    assert.equal(bash("git diff | claude -p 'review this' > out.txt"), 1);
    assert.equal(bash("ssh host claude -p x"), 1);
    assert.equal(bash("docker exec c codex exec x"), 1);
  });

  it("counts a command line it cannot read", () => {
    assert.equal(bash("echo 'unclosed"), 1);
    assert.equal(bash(`echo ${"a".repeat(100_001)}`), 1);
  });

  it("counts a carrier chain deeper than the walk reads", () => {
    assert.equal(bash("env env env env claude -p x"), 1);
    assert.equal(bash("ssh a ssh b ssh c ssh d claude -p x"), 1);
    assert.equal(bash("env claude --version"), 0);
  });

  it("does not count agent CLIs that start no agent run", () => {
    for (const c of ["claude --version", "claude mcp", "codex login", "gemini --help"]) {
      assert.equal(bash(c), 0, c);
    }
    assert.equal(bash("cursor-agent status --json"), 0);
  });

  it("does not count ordinary tool calls or text that only names an agent", () => {
    assert.equal(bash("echo 'claude -p go'"), 0);
    assert.equal(bash("grep -r 'codex exec' docs"), 0);
    assert.equal(bash("npm test"), 0);
    for (const tool of ["Read", "Edit", "SendMessage", "WebFetch"]) {
      assert.equal(childAgentStarts(tool, { command: "claude -p go" }), 0, tool);
    }
  });

  it("does not count a Bash payload without a command string", () => {
    assert.equal(childAgentStarts("Bash"), 0);
    assert.equal(childAgentStarts("Bash", { command: 3 }), 0);
    assert.equal(childAgentStarts("Bash", null), 0);
  });
});

describe("session state file", () => {
  it("round-trips, hashes the id into the name, and ignores garbage", (t) => {
    const home = mkdtempSync(join(tmpdir(), "kit-sess-"));
    t.after(() => rmTemp(home));
    const path = sessionStatePath(home, "../../etc/passwd");
    assert.match(path, /[0-9a-f]{32}\.json$/);
    writeSessionState(path, { ...fresh, calls: 3 });
    assert.deepEqual(readSessionState(path), { ...fresh, calls: 3 });
    writeFileSync(path, "nope");
    assert.equal(readSessionState(path), null);
  });
});

describe("kit gate-limits (compiled)", () => {
  const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");

  /** A repo with `toml` in `.kit.toml`, and a function that sends one PreToolUse call to the gate. */
  const gateRepo = (t: { after: (fn: () => void) => void }, toml: string) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-limits-gate-"));
    t.after(() => rmTemp(dir));
    spawnSync("git", ["init", "-q", dir]);
    writeFileSync(join(dir, ".kit.toml"), `[governance.agent]\n${toml}\n`);
    return (tool = "Read", toolInput: unknown = {}) =>
      spawnSync(process.execPath, [CLI, "gate-limits"], {
        cwd: dir,
        input: JSON.stringify({ session_id: "s-1", tool_name: tool, tool_input: toolInput }),
        encoding: "utf-8",
        env: {
          ...process.env,
          HOME: join(dir, ".home"),
          USERPROFILE: join(dir, ".home"),
          KIT_HIDE_HOOK_SKIP_BANNER: "1",
          KIT_AUDIT_ANCHOR: "0",
          KIT_NO_UPDATE_CHECK: "1",
        },
        timeout: 60_000,
      });
  };

  it("counts a headless agent started from Bash against max_child_agents", (t) => {
    const call = gateRepo(t, "max_child_agents = 1");
    assert.equal(call("Bash", { command: "claude --version" }).status, 0);
    assert.equal(call("Bash", { command: "codex exec 'go'" }).status, 0);
    const second = call("Bash", { command: "claude -p 'go'" });
    assert.equal(second.status, 2, second.stderr);
    assert.match(second.stderr, /started 1 agents \(limit 1\)/);
  });

  it("allows up to the limit, then refuses with exit 2", (t) => {
    const call = gateRepo(t, "max_tool_calls_per_session = 2");
    assert.equal(call().status, 0);
    assert.equal(call().status, 0);
    const third = call();
    assert.equal(third.status, 2, third.stderr);
    assert.match(third.stderr, /limit 2/);
  });

  it("refuses a runaway identical tool-call loop once max_repeated_calls is reached, and resets on a new call", (t) => {
    const call = gateRepo(t, "max_repeated_calls = 2");
    assert.equal(call("Bash", { command: "npm test" }).status, 0);
    assert.equal(call("Bash", { command: "npm test" }).status, 0);
    const third = call("Bash", { command: "npm test" });
    assert.equal(third.status, 2, third.stderr);
    assert.match(third.stderr, /repeated 2 times in a row \(limit 2\)/);
    // A different command resets the repeat streak.
    assert.equal(call("Bash", { command: "git status" }).status, 0);
  });

  it("refuses further calls once max_consecutive_denies is reached, and resets after a passing call", () => {
    const denied = decideSessionLimits(
      { maxConsecutiveDenies: 3 },
      { ...fresh, denyStreak: 3 },
      "Read",
      T0,
    );
    assert.ok("refuse" in denied && /3 consecutive gate denials \(limit 3\)/.test(denied.refuse));
    const ok = decideSessionLimits(
      { maxConsecutiveDenies: 3 },
      { ...fresh, denyStreak: 2 },
      "Read",
      T0,
    );
    assert.ok("next" in ok && ok.next.denyStreak === 0);
  });
});

describe("installLimitsGate", () => {
  it("wires gate-limits for every tool once, and leaves it alone the second time", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-limits-install-"));
    t.after(() => rmTemp(dir));
    spawnSync("git", ["init", "-q", dir]);
    mkdirSync(join(dir, ".claude"));
    const first = await installLimitsGate(dir);
    assert.equal(first.action, "created");
    const settings = JSON.parse(readFileSync(join(dir, first.file), "utf8")) as {
      hooks: { PreToolUse: { matcher: string; hooks: { command: string }[] }[] };
    };
    const group = settings.hooks.PreToolUse.find((g) =>
      g.hooks[0]?.command.endsWith("gate-limits"),
    );
    assert.equal(group?.matcher, "*");
    assert.equal((await installLimitsGate(dir)).action, "unchanged");
  });
});
