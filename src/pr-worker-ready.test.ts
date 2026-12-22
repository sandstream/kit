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
  const { HOME, USERPROFILE } = process.env;
  t.after(() => {
    delete process.env.USERPROFILE;
    Object.assign(process.env, HOME && { HOME }, USERPROFILE && { USERPROFILE });
    rmTemp(home);
  });
  Object.assign(process.env, { HOME: home, USERPROFILE: home });
  const root = join(home, "checkout");
  execFileSync("git", ["init", "-q", root]);
  const problem = (agent: (typeof WORKER_AGENTS)[number]) => agentProblem(root, agent, home, {});
  for (const agent of WORKER_AGENTS) {
    const again = new RegExp(`not in force.*not wired.*\`kit pr-worker install ${agent}\``);
    assert.match(problem(agent)!, again);
    assert.equal(await wireGates(root, agent), null);
  }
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

  writeFileSync(join(root, ".claude", "settings.local.json"), '{"disableAllHooks": true}');
  assert.match(problem("claude")!, /turns off every hook/);
  rmSync(join(home, ".kit", "bin"), { recursive: true });
  assert.match(problem("codex")!, /hook command target missing/);
});
