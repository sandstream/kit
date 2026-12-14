/**
 * Where Claude Code's user folder is: `~/.claude`, or `$CLAUDE_CONFIG_DIR` when it is set
 * (kit-research `turnstone-vs-kit`). Shape-only temp dirs; the real home is never read.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, symlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import {
  claudeConfigHome,
  claudeConfigHomeFor,
  harnessEnv,
  sameDirectory,
} from "./claude-config-home.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("claudeConfigHome", () => {
  it("is ~/.claude without the variable, and the variable's directory with it", () => {
    const home = join(tmpdir(), "h");
    assert.deepEqual(claudeConfigHome(home, {}), {
      dir: join(home, ".claude"),
      shown: "~/.claude",
      fromEnv: false,
    });
    assert.deepEqual(claudeConfigHome(home, { CLAUDE_CONFIG_DIR: " /x/chat " }), {
      dir: "/x/chat",
      shown: "$CLAUDE_CONFIG_DIR",
      fromEnv: true,
    });
    assert.equal(claudeConfigHome(home, { CLAUDE_CONFIG_DIR: "" }).fromEnv, false);
    assert.equal(claudeConfigHome(home, { CLAUDE_CONFIG_DIR: 1 }).fromEnv, false);
  });

  it("applies the process environment only when no home is given", () => {
    assert.equal(harnessEnv(undefined, undefined), process.env);
    assert.deepEqual(
      harnessEnv("/fixture", undefined),
      {},
      "a fixture home never reads the real one",
    );
    const env = { CLAUDE_CONFIG_DIR: "/x" };
    assert.equal(harnessEnv("/fixture", env), env);
    assert.equal(claudeConfigHomeFor("/fixture").dir, join("/fixture", ".claude"));
    assert.equal(claudeConfigHomeFor(undefined, {}).dir, join(homedir(), ".claude"));
  });
});

describe("sameDirectory", () => {
  it("matches through a symlink and folds case only on Windows and macOS", () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "kit-cfghome-")));
    try {
      const real = join(base, "Claude");
      mkdirSync(real);
      assert.equal(sameDirectory(real, real), true);
      if (process.platform !== "win32") {
        // Symlinks need privileges on Windows; the file-id path is the same code either way.
        symlinkSync(real, join(base, "link"));
        assert.equal(sameDirectory(join(base, "link"), real), true);
      }
      const missingA = join(base, "Gone");
      const missingB = join(base, "gone");
      assert.equal(sameDirectory(missingA, missingB, "darwin"), true);
      assert.equal(sameDirectory(missingA, missingB, "win32"), true);
      assert.equal(sameDirectory(missingA, missingB, "linux"), false);
      assert.equal(sameDirectory(real, join(base, "other")), false);
    } finally {
      rmTemp(base);
    }
  });
});
