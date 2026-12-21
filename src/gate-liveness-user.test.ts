import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { GateLiveness } from "./agent-config.js";
import { userGateCommands, userSettingsPath, withUserGates } from "./gate-liveness-user.js";
import { checkGateLiveness } from "./check-security.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const q = (s: string) => `"${s}"`;
const NONE: GateLiveness = {
  everInstalled: false,
  installGate: false,
  envGate: false,
  egressGate: false,
  problems: [],
};

/** A fake home with a startable kit CLI and the given user-level PreToolUse gate subcommands. */
function home(subs: string[], extra: Record<string, unknown> = {}): { dir: string; cli: string } {
  const dir = mkdtempSync(join(tmpdir(), "kit-user-gates-"));
  const cli = join(dir, "cli.js");
  writeFileSync(cli, "");
  mkdirSync(join(dir, ".claude"), { recursive: true });
  const hooks = subs.map((sub) => ({
    matcher: "Bash",
    hooks: [{ type: "command", command: `${q(process.execPath)} ${q(cli)} ${sub}` }],
  }));
  writeFileSync(userSettingsPath(dir), JSON.stringify({ ...extra, hooks: { PreToolUse: hooks } }));
  return { dir, cli };
}

describe("withUserGates", () => {
  it("counts both gates in ~/.claude/settings.json as wired and installed", () => {
    const { dir } = home(["gate-bash", "gate-env"]);
    try {
      const live = withUserGates(NONE, dir);
      assert.equal(live.everInstalled, true);
      assert.equal(live.installGate, true);
      assert.equal(live.envGate, true);
      assert.deepEqual(live.problems, []);
    } finally {
      rmTemp(dir);
    }
  });

  // kit-research turnstone-vs-kit: a launcher starts Claude Code with CLAUDE_CONFIG_DIR set to a
  // per-chat home whose settings.json is {}; the gates in ~/.claude/settings.json do not load.
  it("reads $CLAUDE_CONFIG_DIR/settings.json, not ~/.claude, when the variable is set", () => {
    const { dir } = home(["gate-bash", "gate-env"]);
    const chat = join(dir, "chat-home");
    mkdirSync(chat);
    writeFileSync(join(chat, "settings.json"), "{}");
    try {
      const env = { CLAUDE_CONFIG_DIR: chat };
      assert.equal(userSettingsPath(dir, env), join(chat, "settings.json"));
      assert.equal(withUserGates(NONE, dir, env), NONE, "no user gate is wired");
      assert.deepEqual(userGateCommands(dir, env), []);
      assert.equal(withUserGates(NONE, dir, { CLAUDE_CONFIG_DIR: "  " }).installGate, true);
      writeFileSync(join(chat, "settings.json"), readFileSync(userSettingsPath(dir), "utf-8"));
      const live = withUserGates(NONE, dir, env);
      assert.equal(live.installGate, true);
      assert.equal(live.envGate, true);
    } finally {
      rmTemp(dir);
    }
  });

  it("leaves the project view unchanged when the user file has no kit gate", () => {
    const empty = mkdtempSync(join(tmpdir(), "kit-user-gates-"));
    const other = home(["not-a-gate"]);
    try {
      assert.equal(withUserGates(NONE, empty), NONE);
      assert.equal(withUserGates(NONE, other.dir), NONE);
    } finally {
      rmTemp(empty);
      rmTemp(other.dir);
    }
  });

  it("reports one user gate without the other as installed with a hole", () => {
    const { dir } = home(["gate-bash"]);
    try {
      const live = withUserGates(NONE, dir);
      assert.equal(live.everInstalled, true);
      assert.equal(live.installGate, true);
      assert.equal(live.envGate, false);
    } finally {
      rmTemp(dir);
    }
  });

  it("reads no settings.local.json at user level, and nothing from an unparseable file", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-user-gates-"));
    try {
      mkdirSync(join(dir, ".claude"));
      const hooks = { PreToolUse: [{ matcher: "Bash", hooks: [{ command: "/x/kit gate-bash" }] }] };
      writeFileSync(join(dir, ".claude", "settings.local.json"), JSON.stringify({ hooks }));
      assert.deepEqual(userGateCommands(dir), []);
      writeFileSync(userSettingsPath(dir), "{ not json");
      assert.deepEqual(userGateCommands(dir), []);
    } finally {
      rmTemp(dir);
    }
  });
});

it("reports a user gate whose kit CLI is missing", () => {
  const dir = mkdtempSync(join(tmpdir(), "kit-user-gates-"));
  try {
    mkdirSync(join(dir, ".claude"));
    const cmd = `${q(process.execPath)} ${q(join(dir, "gone.js"))} gate-bash`;
    const hooks = { PreToolUse: [{ matcher: "Bash", hooks: [{ command: cmd }] }] };
    writeFileSync(userSettingsPath(dir), JSON.stringify({ hooks }, null, 2).replace(/\n/g, "\r\n"));
    const live = withUserGates(NONE, dir);
    assert.match(live.problems.join(), /kit CLI missing/);
    assert.deepEqual(live.problemSources, [
      {
        severity: "high",
        evidence: {
          status: "located",
          locations: [
            {
              file: "~/.claude/settings.json",
              line: 8,
              pattern: "pretooluse-gate-command-cannot-start",
            },
          ],
        },
      },
    ]);
  } finally {
    rmTemp(dir);
  }
});

describe("checkGateLiveness with user-level gates", () => {
  it("passes a checkout with no project gates when ~/.claude/settings.json wires both", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-live-user-proj-"));
    const home = mkdtempSync(join(tmpdir(), "kit-live-user-home-"));
    // os.homedir() reads HOME on POSIX and USERPROFILE on Windows; set both to the fake home.
    const prev = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    try {
      const cli = join(home, "cli.js");
      writeFileSync(cli, "");
      const cmd = (sub: string) => `"${process.execPath}" "${cli}" ${sub}`;
      mkdirSync(join(home, ".claude"));
      const hooks = {
        PreToolUse: [
          { matcher: "Bash|PowerShell", hooks: [{ type: "command", command: cmd("gate-bash") }] },
          { matcher: "^mcp__.*", hooks: [{ type: "command", command: cmd("gate-mcp") }] },
          { matcher: "Write|Edit", hooks: [{ type: "command", command: cmd("gate-env") }] },
        ],
        PreSkillShellCommand: [
          { matcher: "Bash|PowerShell", hooks: [{ type: "command", command: cmd("gate-bash") }] },
        ],
      };
      writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ hooks }));
      const result = await checkGateLiveness(dir, {});
      assert.equal(result.status, "pass", result.detail);
      hooks.PreToolUse.pop();
      writeFileSync(userSettingsPath(home), JSON.stringify({ hooks }));
      const missing = await checkGateLiveness(dir, {});
      assert.equal(missing.status, "fail");
      assert.equal(missing.expectedReportedFindingCount, 1);
      assert.deepEqual(missing.findingSources, [
        {
          severity: "high",
          evidence: {
            status: "missing",
            reported: [{ file: "~/.claude/settings.json", pattern: "pretooluse-gate-env-missing" }],
          },
        },
      ]);
    } finally {
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      rmTemp(dir);
      rmTemp(home);
    }
  });
});

/**
 * `kit agent-config --user --broker-gate` writes gate-egress into ~/.claude/settings.json. Liveness
 * reads it there: a stale matcher is repaired at user level, a Codex project is satisfied by Codex's
 * own user-level egress gate, and `kit doctor` counts the egress as scope-bound.
 */
const EGRESS = "Bash|PowerShell|WebFetch";
const codexBlock = (matcher: string, sub: string) =>
  `[[hooks.PreToolUse]]\nmatcher = '${matcher}'\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '"$HOME/.kit/bin/kit" ${sub}'\n`;

/** A project and a fake HOME with the user-level Claude Code gates; the egress matcher is given. */
async function withUserEgress(
  egressMatcher: string,
  body: (dirs: { proj: string; home: string }) => Promise<void>,
): Promise<void> {
  const proj = mkdtempSync(join(tmpdir(), "kit-live-egress-proj-"));
  const home = mkdtempSync(join(tmpdir(), "kit-live-egress-home-"));
  const prev = {
    HOME: process.env.HOME,
    USERPROFILE: process.env.USERPROFILE,
    CODEX_HOME: process.env.CODEX_HOME,
  };
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  delete process.env.CODEX_HOME;
  try {
    const cli = join(home, "cli.js");
    writeFileSync(cli, "");
    const cmd = (sub: string) => `"${process.execPath}" "${cli}" ${sub}`;
    mkdirSync(join(home, ".claude"));
    const hooks = {
      PreToolUse: [
        { matcher: "Bash|PowerShell", hooks: [{ type: "command", command: cmd("gate-bash") }] },
        { matcher: "^mcp__.*", hooks: [{ type: "command", command: cmd("gate-mcp") }] },
        { matcher: "Write|Edit", hooks: [{ type: "command", command: cmd("gate-env") }] },
        { matcher: egressMatcher, hooks: [{ type: "command", command: cmd("gate-egress") }] },
      ],
      PreSkillShellCommand: [
        { matcher: "Bash|PowerShell", hooks: [{ type: "command", command: cmd("gate-bash") }] },
      ],
    };
    writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ hooks }));
    await body({ proj, home });
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    rmTemp(proj);
    rmTemp(home);
  }
}

describe("gate liveness with a user-level gate-egress", () => {
  it("passes with the user-level egress gate, and repairs a stale one at user level", async () => {
    await withUserEgress(EGRESS, async ({ proj }) => {
      const ok = await checkGateLiveness(proj, {});
      assert.equal(ok.status, "pass", ok.detail);
    });
    await withUserEgress("Bash|PowerShell", async ({ proj }) => {
      const stale = await checkGateLiveness(proj, {});
      assert.equal(stale.status, "fail", stale.detail);
      assert.match(stale.detail, /egress gate \(gate-egress\) matcher "Bash\|PowerShell"/);
      // The project command does not touch ~/.claude/settings.json; the user-level one does.
      assert.match(stale.detail, /Run: kit agent-config --user --broker-gate/);
    });
  });

  it("counts Codex's user-level gate-egress for a Codex project gated by gate-bash", async () => {
    await withUserEgress(EGRESS, async ({ proj, home }) => {
      mkdirSync(join(home, ".kit", "bin"), { recursive: true });
      writeFileSync(join(home, ".kit", "bin", "kit"), "", { mode: 0o755 });
      mkdirSync(join(proj, ".codex"));
      writeFileSync(join(proj, ".codex", "config.toml"), codexBlock("^Bash$", "gate-bash"));
      const without = await checkGateLiveness(proj, {});
      assert.equal(without.status, "fail", "no Codex egress gate anywhere");
      assert.match(without.detail, /is wired for Claude Code but not in \.codex\/config\.toml/);
      mkdirSync(join(home, ".codex"));
      writeFileSync(join(home, ".codex", "config.toml"), codexBlock("^Bash$", "gate-egress"));
      const withUser = await checkGateLiveness(proj, {});
      assert.doesNotMatch(withUser.detail, /not in \.codex\/config\.toml/);
    });
  });
});

describe("kit doctor with a user-level gate-egress", () => {
  it("kit doctor counts a user-level egress gate as scope-bound", async () => {
    await withUserEgress(EGRESS, async ({ proj }) => {
      const { runDoctor } = await import("./doctor.js");
      const row = (await runDoctor({}, proj)).checks.find(
        (c) => c.name === "agent egress exposure",
      );
      assert.equal(row?.status, "pass", row?.detail);
    });
  });
});
