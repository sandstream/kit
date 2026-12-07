import { it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { runCli } from "../cli-run.test-support.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const posix = {
  skip: process.platform === "win32" ? "the fake claude is a POSIX shell script" : false,
};

/** A folder with a fake `claude` that answers the two list calls and logs every call. */
function fakeClaude(
  t: TestContext,
  plugins: unknown[],
): { dir: string; env: Record<string, string> } {
  const dir = mkdtempSync(join(tmpdir(), "kit-mod-"));
  t.after(() => rmTemp(dir));
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(dir, "plugins.json"), JSON.stringify(plugins));
  const script = join(bin, "claude");
  writeFileSync(
    script,
    [
      "#!/bin/sh",
      `echo "$*" >> "${join(dir, "calls.log")}"`,
      'case "$*" in',
      '  "plugin marketplace list --json") echo "[]" ;;',
      `  "plugin list --json") cat "${join(dir, "plugins.json")}" ;;`,
      "esac",
      "",
    ].join("\n"),
  );
  chmodSync(script, 0o755);
  return { dir, env: { PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` } };
}

const calls = (dir: string): string[] =>
  readFileSync(join(dir, "calls.log"), "utf8").trim().split("\n");

it(
  "kit mod install adds kit's marketplace, installs the mod and removes the old copy",
  posix,
  async (t) => {
    const { dir, env } = fakeClaude(t, [{ id: "kit-health@kit-health", version: "0.2.10" }]);
    const r = await runCli(["mod", "install"], dir, env);
    assert.equal(r.exitCode, 0, r.stderr);
    const log = calls(dir);
    assert.match(log.find((l) => l.startsWith("plugin marketplace add ")) ?? "", /plugins$/);
    assert.ok(log.includes("plugin install kit-health@kit --scope user"), log.join("\n"));
    assert.ok(log.includes("plugin uninstall kit-health@kit-health"), log.join("\n"));
    assert.match(r.stdout, /Restart Claude Code/);
  },
);

it("kit mod update leaves a machine without the mod alone", posix, async (t) => {
  const { dir, env } = fakeClaude(t, []);
  const r = await runCli(["mod", "update"], dir, env);
  assert.equal(r.exitCode, 0, r.stderr);
  assert.ok(!calls(dir).some((l) => /install|update|add/.test(l)), calls(dir).join("\n"));
  assert.match(r.stdout, /not installed; nothing to update/);
});

it("kit mod --json reports the state, and refuses an unknown subcommand", posix, async (t) => {
  const { dir, env } = fakeClaude(t, [{ id: "kit-health@kit", version: "1.0.0" }]);
  const r = await runCli(["mod", "--json"], dir, env);
  assert.equal(r.exitCode, 0, r.stderr);
  const out = JSON.parse(r.stdout) as { installed: string; bundled: string; legacy: boolean };
  assert.equal(out.installed, "1.0.0");
  assert.equal(out.legacy, false);
  assert.match(out.bundled, /^\d+\.\d+\.\d+/);
  for (const args of [
    ["mod", "bogus"],
    ["mod", "--json", "install"],
    ["mod", "install", "extra"],
  ]) {
    const bad = await runCli(args, dir, env);
    assert.notEqual(bad.exitCode, 0, args.join(" "));
    assert.match(bad.stderr, /Usage: kit mod/);
  }
  assert.ok(
    !calls(dir).some((l) => /install|update|add/.test(l)),
    "a refused call changes nothing",
  );
});
