/**
 * `kit agent-config --user` writes kit's gate-bash hook into Codex's user config, which Codex reads
 * in every project, trusted or not. Every test uses its own temporary home and passes the
 * environment in, so the real `~/.codex` and `$CODEX_HOME` are never read or written. HOME points at
 * the same folder: the hook's command names `~/.kit/bin/kit` when that file exists.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "smol-toml";
import { describeUserCodexGate, installUserCodexGate } from "./agent-config-user-codex.js";
import { codexGateHooks, codexKitHooks } from "./codex-hook-trust.js";
import { ORCHESTRATION_MCP_MATCHER } from "./orchestration-mcp-tools.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { useTempHome } from "./temp-home.test-support.js";

function withHome(fn: (home: string) => Promise<void>): () => Promise<void> {
  return async () => {
    const home = mkdtempSync(join(tmpdir(), "kit-agent-user-codex-"));
    const restoreHome = useTempHome(home);
    try {
      await fn(home);
    } finally {
      restoreHome();
      rmTemp(home);
    }
  };
}

const configOf = (dir: string) => join(dir, "config.toml");

describe("installUserCodexGate", () => {
  it(
    "creates $CODEX_HOME/config.toml with kit's gate, which reads back as TOML",
    withHome(async (home) => {
      const codex = join(home, "elsewhere");
      const r = await installUserCodexGate(home, { CODEX_HOME: codex });
      assert.equal(r.action, "created", r.detail);
      assert.equal(r.file, "$CODEX_HOME/config.toml");
      const text = readFileSync(configOf(codex), "utf-8");
      parse(text);
      const hooks = codexGateHooks(text);
      assert.deepEqual(
        hooks.map((h) => h.matcher),
        ["^Bash$", ORCHESTRATION_MCP_MATCHER],
      );
      assert.equal(existsSync(join(home, ".codex")), false, "only $CODEX_HOME is written");
      assert.deepEqual(r.configDir, { variable: "CODEX_HOME", dir: codex });
      assert.ok(
        describeUserCodexGate(r).some((l) =>
          l.includes(`written to ${codex} because CODEX_HOME is set`),
        ),
      );
      assert.match((r.next ?? []).join(" "), /\/hooks/, "says Codex runs it only once trusted");
    }),
  );

  it(
    "uses ~/.codex when CODEX_HOME is unset",
    withHome(async (home) => {
      const r = await installUserCodexGate(home, {});
      assert.equal(r.file, "~/.codex/config.toml");
      assert.equal(codexGateHooks(readFileSync(configOf(join(home, ".codex")), "utf-8")).length, 2);
    }),
  );

  it(
    "merges into an existing config without dropping a key, and keeps the file as it was",
    withHome(async (home) => {
      const dir = join(home, ".codex");
      mkdirSync(dir);
      const original = [
        'model = "o3"',
        "",
        '[projects."/work/app"]',
        'trust_level = "trusted"',
        "",
        '[hooks.state."/x/hooks.json:pre_tool_use:0:0"]',
        'trusted_hash = "sha256:abc"',
        "",
      ].join("\n");
      writeFileSync(configOf(dir), original);
      const r = await installUserCodexGate(home, {});
      assert.equal(r.action, "updated", r.detail);
      const text = readFileSync(configOf(dir), "utf-8");
      assert.ok(text.startsWith(original), "kit appends; the user's text stays byte for byte");
      const doc = parse(text) as {
        model?: string;
        projects?: Record<string, unknown>;
        hooks?: { state?: Record<string, unknown> };
      };
      assert.equal(doc.model, "o3");
      assert.equal(JSON.stringify(doc.projects), '{"/work/app":{"trust_level":"trusted"}}');
      assert.ok(doc.hooks?.state?.["/x/hooks.json:pre_tool_use:0:0"]);
      assert.equal(readFileSync(`${configOf(dir)}.bak`, "utf-8"), original);
    }),
  );
});

describe("installUserCodexGate: a second run", () => {
  it(
    "is unchanged on a second run",
    withHome(async (home) => {
      await installUserCodexGate(home, {});
      const first = readFileSync(configOf(join(home, ".codex")), "utf-8");
      const r = await installUserCodexGate(home, {});
      assert.equal(r.action, "unchanged", r.detail);
      assert.equal(readFileSync(configOf(join(home, ".codex")), "utf-8"), first);
      assert.equal(codexGateHooks(first).length, 2, "no duplicate hook");
    }),
  );

  it(
    "asks for no step once the user config trusts every hook",
    withHome(async (home) => {
      const dir = join(home, ".codex");
      await installUserCodexGate(home, {});
      const text = readFileSync(configOf(dir), "utf-8");
      const trust = codexKitHooks(text)
        .map(
          (h) =>
            `\n[hooks.state.'${configOf(dir)}:pre_tool_use:${h.groupIndex}:${h.handlerIndex}']\ntrusted_hash = "${h.hash}"\n`,
        )
        .join("");
      writeFileSync(configOf(dir), text + trust);
      const r = await installUserCodexGate(home, {});
      assert.equal(r.action, "unchanged", r.detail);
      assert.deepEqual(r.next ?? [], []);
    }),
  );
});

describe("installUserCodexGate: what it refuses", () => {
  it(
    "refuses a config that is not TOML, and leaves it as it was",
    withHome(async (home) => {
      const dir = join(home, ".codex");
      mkdirSync(dir);
      writeFileSync(configOf(dir), "model = ");
      const r = await installUserCodexGate(home, {});
      assert.equal(r.action, "failed");
      assert.match(r.detail ?? "", /not valid TOML/);
      assert.equal(readFileSync(configOf(dir), "utf-8"), "model = ");
      assert.equal(existsSync(`${configOf(dir)}.bak`), false);
    }),
  );

  it(
    "refuses a config whose hooks cannot take an appended table, and writes nothing",
    withHome(async (home) => {
      const dir = join(home, ".codex");
      mkdirSync(dir);
      const inline = "hooks = { PreToolUse = [] }\n";
      writeFileSync(configOf(dir), inline);
      const r = await installUserCodexGate(home, {});
      assert.equal(r.action, "failed");
      assert.equal(readFileSync(configOf(dir), "utf-8"), inline);
    }),
  );

  it(
    "writes nothing in read-only mode",
    withHome(async (home) => {
      const prev = process.env.KIT_READ_ONLY;
      process.env.KIT_READ_ONLY = "1";
      try {
        const r = await installUserCodexGate(home, {});
        assert.equal(r.action, "skipped");
        assert.equal(existsSync(join(home, ".codex")), false);
      } finally {
        if (prev === undefined) delete process.env.KIT_READ_ONLY;
        else process.env.KIT_READ_ONLY = prev;
      }
    }),
  );
});

describe("describeUserCodexGate", () => {
  it("names the file, the result, the steps and what Codex does not get", () => {
    const lines = describeUserCodexGate({
      file: "~/.codex/config.toml",
      action: "created",
      next: ["trust it in /hooks"],
    });
    assert.equal(lines[0], "~/.codex/config.toml: created");
    assert.ok(lines.includes("  next: trust it in /hooks"));
    assert.match(lines.join("\n"), /gate-env: not written/);
  });
});
