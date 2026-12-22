import { it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readWrapperText } from "./agent-config-hook-liveness.js";
import { codexGateStatus } from "./codex-hook-trust.js";
import { WORKER_AGENTS } from "./pr-worker.js";
import { agentProblem, wireGates } from "./pr-worker-ready.js";
import { getKitVersionSync } from "./update-check.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("an agent starts only where kit's gates for it are in force, and Codex only where it can push", async (t) => {
  const home = realpathSync.native(mkdtempSync(join(tmpdir(), "kit-prw-ready-")));
  t.after(() => rmTemp(home));
  Object.assign(process.env, { HOME: home, USERPROFILE: home });
  // The kit that the hooks start: Windows hooks name it, POSIX hooks reach it through ~/.kit/bin.
  const [kit, root] = [join(home, "kit"), join(home, "checkout")];
  mkdirSync(kit);
  const pkg = JSON.stringify({ name: "sandstream-kit", version: getKitVersionSync() });
  for (const file of ["cli.js", "gate.js", "package.json"]) writeFileSync(join(kit, file), pkg);
  process.argv[1] = join(kit, "cli.js");
  execFileSync("git", ["init", "-q", root]);
  const problem = (agent: (typeof WORKER_AGENTS)[number]) => agentProblem(root, agent, home, {});
  for (const agent of WORKER_AGENTS) {
    assert.match(problem(agent)!, new RegExp(`not wired.*\`kit pr-worker install ${agent}\``));
  }
  for (const other of [".claude", ".agents"]) mkdirSync(join(root, other));
  assert.equal(await wireGates(root, "codex"), null);
  assert.deepEqual([problem("claude"), problem("agy")], [null, null]);
  assert.match(problem("codex")!, /accept the trust prompt.*open \/hooks/);

  // The person answers Codex's two questions; Codex stores them like this.
  const trust = codexGateStatus(root, home, {})!.hooks.map((h) => {
    const key = `${join(root, ".codex", "config.toml")}:pre_tool_use:${h.groupIndex}:${h.handlerIndex}`;
    return `[hooks.state.'${key}']\ntrusted_hash = "${h.hash}"\n`;
  });
  const trusted = `[projects.'${root}']\ntrust_level = "trusted"\n${trust.join("")}`;
  mkdirSync(join(home, ".codex"));
  const user = join(home, ".codex", "config.toml");
  writeFileSync(user, trusted);
  assert.match(problem("codex")!, /^Codex's sandbox has no network/);
  writeFileSync(user, `${trusted}[sandbox_workspace_write]\nnetwork_access = true\n`);
  assert.equal(problem("codex"), null);

  // A folder without its package.json is a program that kit cannot name: no answer is no yes.
  rmSync(join(kit, "package.json"));
  for (const agent of WORKER_AGENTS) assert.match(problem(agent)!, /does not start kit/, agent);
  rmSync(kit, { recursive: true });
  for (const agent of WORKER_AGENTS) assert.match(problem(agent)!, /missing|not wired/, agent);
  writeFileSync(join(root, ".claude", "settings.local.json"), '{"disableAllHooks": true}');
  assert.match(problem("claude")!, /turns off every hook/);
});

it("reads a wrapper only from a small regular file, and never waits for a named pipe", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kit-wrapper-"));
  t.after(() => rmTemp(dir));
  const [small, large, pipe] = ["small", "large", "pipe"].map((name) => join(dir, name));
  writeFileSync(small!, "text");
  writeFileSync(large!, "x".repeat(64 * 1024 + 1));
  if (process.platform !== "win32") execFileSync("mkfifo", [pipe!]);
  assert.deepEqual([small!, large!, pipe!, dir].map(readWrapperText), ["text", null, null, null]);
});
