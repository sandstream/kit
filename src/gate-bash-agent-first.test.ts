/**
 * The five refusals that sent the agent to the person in kit-research
 * `human-needs-genie-needs-vs-kit` (a 25-command session, 10 refused) now name an action the agent
 * takes itself. Each was measured through `kit gate-bash` with a Claude Code payload, and each has
 * a safe agent step: a push to `main` becomes a branch and a pull request, `--no-verify` becomes
 * the hook's own report, `git reset --hard` keeps the work on a branch first, `rm -rf /` deletes a
 * named path, and `gh pr merge --admin` leaves the pull request open for the person.
 *
 * Driven through the compiled CLI with a Claude Code and a Codex payload; nothing here reaches
 * the network (every command is refused before a registry request).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");

const ASKS_PERSON =
  /Ask the person|Hand it to the person|have a person run|a person decides|run it yourself/;

const MEASURED: Array<[command: string, agentStep: RegExp]> = [
  ["git push origin main", /git push origin HEAD:<topic-branch>[\s\S]*gh pr create/],
  ["git push --no-verify origin topic", /Drop the flag[\s\S]*fix what the hook reports/],
  ["git reset --hard HEAD~1", /commit it on a branch \(`git switch -c wip\/<name>`/],
  ["rm -rf /", /Delete the specific paths you mean inside the repository/],
  ["gh pr merge 1 --admin", /Leave the pull request open and report that it is ready/],
];

const HARNESSES: Record<string, (command: string) => unknown> = {
  "Claude Code": (command) => ({ tool_name: "Bash", tool_input: { command } }),
  Codex: (command) => ({
    session_id: "s",
    turn_id: "turn-1",
    hook_event_name: "PreToolUse",
    model: "gpt-5",
    tool_name: "Bash",
    tool_use_id: "call-1",
    tool_input: { command },
  }),
};

function gateBash(payload: unknown): { status: number | null; stderr: string } {
  const r = spawnSync(process.execPath, [CLI_PATH, "gate-bash"], {
    input: JSON.stringify(payload),
    encoding: "utf-8",
    env: { ...process.env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_AUDIT_ANCHOR: "0" },
    timeout: 60_000,
  });
  return { status: r.status, stderr: r.stderr ?? "" };
}

describe("gate-bash: the measured refusals offer the agent's own action first", () => {
  for (const [command, agentStep] of MEASURED) {
    for (const [harness, shape] of Object.entries(HARNESSES)) {
      it(`${harness}: ${command}`, () => {
        const r = gateBash(shape(command));
        assert.equal(r.status, 2, r.stderr);
        assert.match(r.stderr, agentStep);
        assert.doesNotMatch(r.stderr, ASKS_PERSON);
        assert.doesNotMatch(r.stderr, /Triage it first/);
      });
    }
  }
});
