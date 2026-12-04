/** `kit agent-plugins` end to end: the compiled CLI in a fixture project with a fixture home. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runCli } from "../cli-run.test-support.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const M = "claude-plugins-official";
function write(base: string, files: Record<string, string>): void {
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(base, path)), { recursive: true });
    writeFileSync(join(base, path), body);
  }
}
function fixture(): { home: string; root: string; env: Record<string, string> } {
  const home = mkdtempSync(join(tmpdir(), "kit-agent-plugins-home-"));
  const root = mkdtempSync(join(tmpdir(), "kit-agent-plugins-root-"));
  const dir = join(home, ".claude", "plugins", "cache", M, "vercel", "1.0.0");
  write(home, {
    [join(".claude", "plugins", "cache", M, "vercel", "1.0.0", ".claude-plugin", "plugin.json")]:
      JSON.stringify({ name: "vercel" }),
    ".claude/settings.json": JSON.stringify({ enabledPlugins: {} }),
    ".claude/plugins/installed_plugins.json": JSON.stringify({
      plugins: { [`vercel@${M}`]: [{ scope: "user", installPath: dir, version: "1.0.0" }] },
    }),
  });
  write(root, { "package.json": "{}", ".claude/settings.local.json": '{ "model": "x" }' });
  return { home, root, env: { HOME: home, USERPROFILE: home } };
}

describe("kit agent-plugins", () => {
  it("--json reports the plugin to turn off and writes nothing", async () => {
    const { home, root, env } = fixture();
    try {
      const r = await runCli(["agent-plugins", "--json"], root, env);
      assert.equal(r.exitCode, 0, r.stderr);
      const out = JSON.parse(r.stdout) as { off: { id: string }[]; applied: unknown };
      assert.deepEqual(
        out.off.map((o) => o.id),
        [`vercel@${M}`],
      );
      assert.equal(out.applied, null);
      assert.equal(
        readFileSync(join(root, ".claude", "settings.local.json"), "utf8"),
        '{ "model": "x" }',
      );
    } finally {
      rmTemp(home);
      rmTemp(root);
    }
  });

  it("--apply turns it off in settings.local.json, and the next run has nothing to turn off", async () => {
    const { home, root, env } = fixture();
    try {
      const r = await runCli(["agent-plugins", "--apply"], root, env);
      assert.equal(r.exitCode, 0, r.stderr);
      assert.match(r.stdout, /turned 1 plugin\(s\) off/);
      const s = JSON.parse(readFileSync(join(root, ".claude", "settings.local.json"), "utf8"));
      assert.deepEqual(s, { model: "x", enabledPlugins: { [`vercel@${M}`]: false } });
      const again = await runCli(["agent-plugins", "--json"], root, env);
      assert.deepEqual((JSON.parse(again.stdout) as { off: unknown[] }).off, []);
    } finally {
      rmTemp(home);
      rmTemp(root);
    }
  });
});
