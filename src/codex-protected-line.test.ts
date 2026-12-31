/**
 * Codex skips kit's hooks until a person trusts them. `kit agent-config` and `kit setup` end with one
 * line that says so, and stay quiet once Codex runs them. Every test has its own home and project.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { installUserCodexGate } from "./agent-config-user-codex.js";
import { codexGateTomlBlock, kitGateInvocation } from "./agent-config.js";
import { codexKitHooks, type CodexGateHook } from "./codex-hook-trust.js";
import { codexProjectLine, codexUserLine } from "./codex-protected-line.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** Record trust for the hooks in `config` that `which` picks, as Codex does in the user config. */
function trust(home: string, config: string, which: (h: CodexGateHook) => boolean): void {
  for (const h of codexKitHooks(readFileSync(config, "utf-8")).filter(which)) {
    appendFileSync(
      join(home, ".codex", "config.toml"),
      `\n[hooks.state.'${config}:pre_tool_use:${h.groupIndex}:${h.handlerIndex}']\ntrusted_hash = "${h.hash}"\n`,
    );
  }
}

function withDirs(fn: (home: string, root: string) => Promise<void> | void) {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-codex-line-"));
    const home = join(dir, "home");
    const root = join(dir, "app");
    for (const d of [home, root]) mkdirSync(join(d, ".codex"), { recursive: true });
    try {
      await fn(home, root);
    } finally {
      rmTemp(dir);
    }
  };
}

const userConfig = (home: string) => join(home, ".codex", "config.toml");

describe("codexUserLine", () => {
  it(
    "says Codex is NOT protected, with the exact commands, until every hook is trusted",
    withDirs(async (home) => {
      await installUserCodexGate(home, {});
      const line = codexUserLine(home, {}) ?? "";
      assert.match(line, /^Codex is NOT protected yet: open Codex, type \/hooks/);
      assert.ok(line.includes(`\`${kitGateInvocation()}\``), line);
      trust(home, userConfig(home), (h) => h.gate === "gate-bash");
      assert.match(codexUserLine(home, {}) ?? "", /^Codex does not run all of kit's gates yet/);
      trust(home, userConfig(home), (h) => h.gate === "gate-mcp");
      assert.equal(codexUserLine(home, {}), null);
    }),
  );

  it(
    "is quiet when kit wrote no Codex hook",
    withDirs((home) => {
      assert.equal(codexUserLine(home, {}), null);
    }),
  );
});

describe("codexProjectLine", () => {
  const wire = (root: string) => {
    const config = join(root, ".codex", "config.toml");
    writeFileSync(config, codexGateTomlBlock("^Bash$", kitGateInvocation()));
    return config;
  };

  it(
    "counts a trusted hook as not running while the project itself is not trusted",
    withDirs((home, root) => {
      const config = wire(root);
      writeFileSync(userConfig(home), "");
      trust(home, config, () => true);
      assert.match(codexProjectLine(root, home, {}) ?? "", /^Codex is NOT protected yet/);
      appendFileSync(userConfig(home), `\n[projects.'${root}']\ntrust_level = "trusted"\n`);
      assert.equal(codexProjectLine(root, home, {}), null);
    }),
  );

  it(
    "does not call Codex unprotected when the user-level gate already judges commands",
    withDirs(async (home, root) => {
      wire(root);
      await installUserCodexGate(home, {});
      trust(home, userConfig(home), () => true);
      const line = codexProjectLine(root, home, {}) ?? "";
      assert.match(line, /^Codex does not run all of kit's gates yet/);
    }),
  );
});

describe("the commands print it", () => {
  const cli = fileURLToPath(new URL("./cli.js", import.meta.url));
  const run = (home: string, root: string, args: string[]) => {
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home };
    Object.assign(env, { KIT_NO_DOWNLOAD: "1", NO_COLOR: "1" });
    for (const key of ["CODEX_HOME", "CLAUDE_CONFIG_DIR"]) delete env[key];
    const r = spawnSync(process.execPath, [cli, ...args], { cwd: root, env, encoding: "utf-8" });
    return r.stdout.split("\n").filter((l) => l.includes("Codex is NOT protected yet"));
  };

  it(
    "agent-config --user, agent-config and setup each say it once",
    withDirs((home, root) => {
      writeFileSync(join(root, "AGENTS.md"), "# app\n");
      writeFileSync(join(root, ".kit.toml"), "[tools]\n"); // no tool: setup downloads nothing
      for (const args of [
        ["agent-config", "--user"],
        ["agent-config"],
        ["setup", "--non-interactive"],
      ])
        assert.equal(run(home, root, args).length, 1, args.join(" "));
    }),
  );
});
