import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { decideBashGate } from "./install-gate.js";
import { countWorktrees } from "./install-gate-stash.js";
import { withNextStep } from "./install-gate-next-step.js";

let root = "";
let single = "";
let shared = "";
let linked = "";

function git(cwd: string, ...args: string[]): void {
  execFileSync("git", args, { cwd, stdio: "ignore" });
}

/** A real repository with one commit, so `git worktree add` can check it out. */
function repo(name: string): string {
  const dir = join(root, name);
  mkdirSync(dir);
  git(dir, "init", "-q");
  const id = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"];
  git(dir, ...id, "commit", "-q", "--allow-empty", "-m", "i");
  return dir;
}

before(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "kit-stash-")));
  single = repo("single");
  shared = repo("shared");
  linked = join(root, "shared-wt");
  git(shared, "worktree", "add", "-q", "-b", "wt", linked);
});

after(() => rmSync(root, { recursive: true, force: true }));

/** A path as a command names it: the gate's tokenizer reads a backslash as an escape. */
const q = (path: string) => `'${path.replace(/\\/g, "/")}'`;

/** The refusal as gate-bash prints it: the reason, then its class's next step. */
async function refused(command: string, cwd: string): Promise<string | null> {
  const verdict = await decideBashGate(command, undefined, cwd);
  return verdict.block ? withNextStep(verdict.reason, verdict.refusal, ". ") : null;
}

const WRITES = [
  "git stash",
  "git stash push",
  "git stash push -m wip",
  "git stash -m wip",
  "git stash -u",
  "git stash save wip",
  "git stash pop",
  "git stash apply stash@{1}",
  "git stash branch fix",
  "git stash store abc123",
];

describe("gate-bash: git stash where refs/stash is shared by worktrees", () => {
  it("allows every form but drop and clear in a repository with one worktree", async () => {
    for (const command of WRITES) assert.equal(await refused(command, single), null, command);
    assert.match((await refused("git stash drop", single)) ?? "", /cannot be undone/);
  });

  it("refuses the forms that write or apply the stash with two worktrees, from either", async () => {
    for (const cwd of [shared, linked]) {
      for (const command of WRITES) {
        const reason = await refused(command, cwd);
        assert.match(reason ?? "", /`refs\/stash` is shared by the 2 worktrees/, command);
        assert.match(reason ?? "", /WIP branch.*separate worktree.*git show origin\/main:<path>/);
      }
    }
  });

  it("allows list, show and create with two worktrees", async () => {
    for (const command of ["git stash list", "git stash show -p stash@{0}", "git stash create"])
      assert.equal(await refused(command, shared), null, command);
  });

  it("reads -C, -c, cd chains, quoting and sh -c the way the rest of the gate does", async () => {
    const commands = [
      `git -C ${q(shared)} stash pop`,
      `git -c core.quotepath=off -C ${q(linked)} stash apply`,
      `cd ${q(shared)} && git stash pop`,
      `cd ${q(linked)}; "git" 'stash' "pop"`,
      `sh -c "cd ${q(shared)} && git stash"`,
      `echo $(git -C ${q(shared)} stash pop)`,
    ];
    for (const command of commands)
      assert.match((await refused(command, single)) ?? "", /shared by the 2 worktrees/, command);
    assert.equal(await refused(`git -C ${q(single)} stash pop`, single), null);
  });

  it("refuses the writing forms when the worktrees cannot be counted (fail-closed)", async () => {
    const outside = mkdtempSync(join(tmpdir(), "kit-stash-none-"));
    try {
      assert.match((await refused("git stash pop", outside)) ?? "", /could not be counted/);
      assert.match((await refused("git --git-dir=x stash", single)) ?? "", /could not be counted/);
      assert.equal(await refused("git stash list", outside), null);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("refuses the writing forms when git cannot be run (fail-closed)", async () => {
    const saved = process.env.PATH;
    process.env.PATH = join(root, "no-git-here");
    try {
      assert.match((await refused("git stash pop", single)) ?? "", /could not be counted/);
      assert.equal(await refused("git stash show", single), null);
    } finally {
      process.env.PATH = saved;
    }
  });
});

// Claude Code and Codex both route their Bash tool to `kit gate-bash` with these payloads.
const PAYLOADS: Record<string, (command: string) => unknown> = {
  "Claude Code": (command) => ({ tool_name: "Bash", tool_input: { command } }),
  Codex: (command) => ({
    hook_event_name: "PreToolUse",
    tool_name: "Bash",
    tool_input: { command },
  }),
};

describe("git stash with two worktrees: compiled gate-bash, per harness", () => {
  const cli = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
  const gateBash = (payload: unknown, cwd: string) =>
    spawnSync(process.execPath, [cli, "gate-bash"], {
      cwd,
      input: JSON.stringify(payload),
      encoding: "utf-8",
      env: { ...process.env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_AUDIT_ANCHOR: "0" },
      timeout: 60_000,
    });

  for (const [harness, payload] of Object.entries(PAYLOADS)) {
    it(`${harness}: exit 2 on git stash pop in a linked worktree, exit 0 on git stash list`, () => {
      const r = gateBash(payload("git stash pop"), linked);
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /`refs\/stash` is shared by the 2 worktrees/);
      assert.equal(gateBash(payload("git stash list"), linked).status, 0);
      assert.equal(gateBash(payload("git stash pop"), single).status, 0);
    });
  }
});

describe("countWorktrees: git worktree list --porcelain", () => {
  it("counts live worktrees, not a bare entry or a prunable one", () => {
    const out = [
      "worktree /r\nbare\n",
      "worktree /r/a\nHEAD abc\nbranch refs/heads/a\n",
      "worktree C:/r/b\nHEAD abc\ndetached\n",
      "worktree /r/gone\nHEAD abc\nprunable gitdir file points to non-existent location\n",
    ].join("\n");
    assert.equal(countWorktrees(out), 2);
    assert.equal(countWorktrees(out.replace(/\n/g, "\r\n")), 2);
    assert.equal(countWorktrees(""), 0);
  });
});
