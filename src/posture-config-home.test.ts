/**
 * The config-home facts `kit posture` prints when `CLAUDE_CONFIG_DIR` or `CODEX_HOME` moves a
 * harness's user config away from `~/.claude` / `~/.codex` (kit-research `turnstone-vs-kit`).
 * Shape-only temp dirs passed in; the real home is never read.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { configHomeLine, configHomes, strandedUserGates } from "./posture-config-home.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CODEX_GATE = `[[hooks.PreToolUse]]\nmatcher = "^Bash$"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '"$HOME/.kit/bin/kit" gate-bash'\n`;

function claudeGates(dir: string, subs: string[]): void {
  mkdirSync(dir, { recursive: true });
  const hooks = subs.map((sub) => ({
    matcher: "Bash",
    hooks: [{ type: "command", command: `"$HOME/.kit/bin/kit" ${sub}` }],
  }));
  writeFileSync(join(dir, "settings.json"), JSON.stringify({ hooks: { PreToolUse: hooks } }));
}

function withHome(fn: (home: string) => void): () => void {
  return () => {
    const home = realpathSync(mkdtempSync(join(tmpdir(), "kit-posture-cfg-")));
    try {
      fn(home);
    } finally {
      rmTemp(home);
    }
  };
}

describe("configHomes", () => {
  it(
    "is empty without the variables, and names each moved home with the kit gates in it",
    withHome((home) => {
      claudeGates(join(home, ".claude"), ["gate-bash", "gate-env"]);
      assert.deepEqual(configHomes(home, {}), []);
      const claude = join(home, "chat", "claude");
      const codex = join(home, "chat", "codex");
      claudeGates(claude, ["gate-egress", "gate-bash"]);
      mkdirSync(codex, { recursive: true });
      writeFileSync(join(codex, "config.toml"), CODEX_GATE);
      assert.deepEqual(configHomes(home, { CLAUDE_CONFIG_DIR: claude, CODEX_HOME: codex }), [
        {
          harness: "claude-code",
          variable: "CLAUDE_CONFIG_DIR",
          default: "~/.claude",
          kit_gates: ["gate-bash", "gate-egress"],
        },
        { harness: "codex", variable: "CODEX_HOME", default: "~/.codex", kit_gates: ["gate-bash"] },
      ]);
      writeFileSync(join(codex, "config.toml"), "not = [toml");
      assert.deepEqual(configHomes(home, { CODEX_HOME: codex })[0]?.kit_gates, []);
    }),
  );
});

describe("configHomeLine", () => {
  it("names the directory from the variable, or the variable when it is not in env", () => {
    const h = {
      harness: "claude-code" as const,
      variable: "CLAUDE_CONFIG_DIR" as const,
      default: "~/.claude" as const,
      kit_gates: [],
    };
    assert.equal(
      configHomeLine(h, { CLAUDE_CONFIG_DIR: "/chat/home" }),
      "Claude Code config home is /chat/home (CLAUDE_CONFIG_DIR), not ~/.claude: kit's user-level gates are not installed there",
    );
    assert.equal(
      configHomeLine({ ...h, kit_gates: ["gate-bash"] }, {}),
      "Claude Code config home is $CLAUDE_CONFIG_DIR (CLAUDE_CONFIG_DIR), not ~/.claude: kit's user-level gates installed there: gate-bash",
    );
  });
});

describe("strandedUserGates", () => {
  it(
    "lists the ~/.claude gates Claude Code does not read while CLAUDE_CONFIG_DIR points elsewhere",
    withHome((home) => {
      claudeGates(join(home, ".claude"), ["gate-bash", "gate-env"]);
      const chat = join(home, "chat");
      mkdirSync(chat);
      const none = () => false;
      assert.deepEqual(strandedUserGates(home, {}, none), [], "no variable, nothing stranded");
      const env = { CLAUDE_CONFIG_DIR: chat };
      assert.deepEqual(strandedUserGates(home, env, none), ["gate-bash", "gate-env"]);
      assert.deepEqual(
        strandedUserGates(home, env, (g) => g === "gate-bash"),
        ["gate-env"],
        "a gate wired where Claude Code reads is not stranded",
      );
    }),
  );
});
