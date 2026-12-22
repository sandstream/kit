import { it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { codexGateStatus } from "./codex-hook-trust.js";
import { WORKER_AGENTS } from "./pr-worker.js";
import { agentProblem, wireGates } from "./pr-worker-ready.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("an agent starts only where kit's gates for it are in force, and Codex only where it can push", async (t) => {
  const home = realpathSync.native(mkdtempSync(join(tmpdir(), "kit-prw-ready-")));
  t.after(() => rmTemp(home));
  // This file's process runs this test alone, so its environment is not put back.
  Object.assign(process.env, { HOME: home, USERPROFILE: home });
  // The kit that the hooks start: Windows hooks name it, POSIX hooks reach it through ~/.kit/bin.
  const kit = join(home, "kit");
  mkdirSync(kit);
  for (const file of ["cli.js", "gate.js"]) writeFileSync(join(kit, file), "");
  process.argv[1] = join(kit, "cli.js");
  const root = join(home, "checkout");
  execFileSync("git", ["init", "-q", root]);
  const problem = (agent: (typeof WORKER_AGENTS)[number]) => agentProblem(root, agent, home, {});
  for (const agent of WORKER_AGENTS) {
    const again = new RegExp(`not in force.*not wired.*\`kit pr-worker install ${agent}\``);
    assert.match(problem(agent)!, again);
  }
  for (const other of [".claude", ".agents"]) mkdirSync(join(root, other));
  assert.equal(await wireGates(root, "codex"), null);
  assert.equal(problem("claude"), null);
  assert.equal(problem("agy"), null);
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

  rmSync(kit, { recursive: true });
  for (const agent of WORKER_AGENTS) assert.match(problem(agent)!, /missing|not wired/, agent);
  writeFileSync(join(root, ".claude", "settings.local.json"), '{"disableAllHooks": true}');
  assert.match(problem("claude")!, /turns off every hook/);
});
