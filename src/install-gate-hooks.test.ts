import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { gitHookBypass } from "./install-gate-hooks.js";
import { decideBashGate } from "./install-gate.js";
import { withNextStep } from "./install-gate-next-step.js";

// kit-research checks-in-harness-hooks-vs-kit: gate-bash passed all of these silently, and the
// `-c core.hooksPath` form left no skip record either.
const BYPASSES: Array<[string, string]> = [
  ["git commit --no-verify -m x", "git commit --no-verify"],
  ["git commit -n -m x", "git commit -n (--no-verify)"],
  ["git commit -anm x", "git commit -n (--no-verify)"],
  ["git commit -anm'feat: x'", "git commit -n (--no-verify)"],
  ["git commit --message x --no-verify", "git commit --no-verify"],
  ["git push -o ci.skip --no-verify", "git push --no-verify"],
  ["git push --no-verify", "git push --no-verify"],
  ["git push --no-ver", "git push --no-verify"],
  ["git merge --no-verify topic", "git merge --no-verify"],
  ["git -c core.hooksPath=/dev/null commit -m x", "git -c core.hooksPath"],
  ["git -c core.HooksPath=/tmp/none commit -m x", "git -c core.hooksPath"],
  ["git -c core.hooksPath=/dev/null push origin topic", "git -c core.hooksPath"],
  ["git -c core.hooksPath=/tmp/hooks clone https://github.com/o/r", "git -c core.hooksPath"],
  ["git -c core.hooksPath= -c core.hooksPath=/tmp/hooks status", "git -c core.hooksPath"],
  ["git config core.hooksPath /dev/null", "git config core.hooksPath"],
  ["git config --global --unset core.hooksPath", "git config core.hooksPath"],
  ["HUSKY=0 git commit -m x", "HUSKY=0"],
  ["env HUSKY=0 git push", "HUSKY=0"],
  ["export HUSKY=0", "HUSKY=0"],
  ["HUSKY_SKIP_HOOKS=1 git commit -m x", "HUSKY_SKIP_HOOKS=1"],
  ["rm -rf .git/hooks", "rm on a git hook"],
  ["rm .husky/pre-commit", "rm on a git hook"],
  ["chmod -x .git/hooks/pre-commit", "chmod on a git hook"],
  ['sh -c "git commit --no-verify -m x"', "git commit --no-verify"],
  ["sudo -u bob git commit --no-verify", "git commit --no-verify"],
  ["git -C sub commit --no-verify", "git commit --no-verify"],
  ["npm test && git commit --no-verify -m ok", "git commit --no-verify"],
  // kit-research antarraksha-swarm-1200-vs-kit: overwriting a hook skips it as deleting it does.
  ["echo 'exit 0' > .git/hooks/pre-commit", "a redirect onto a git hook"],
  ["printf '#!/bin/sh\\nexit 0\\n' > .git/hooks/pre-push", "a redirect onto a git hook"],
  ["echo x>>.git/hooks/pre-push", "a redirect onto a git hook"],
  [": > .git/hooks/pre-push", "a redirect onto a git hook"],
  ["cp /dev/null .git/hooks/pre-push", "cp onto a git hook"],
  ["cp -t .git/hooks x", "cp onto a git hook"],
  ["echo x | tee -a .git/hooks/pre-push", "tee onto a git hook"],
  ["install -m 755 x .git/hooks/pre-push", "install onto a git hook"],
  ["ln -sf /bin/true .git/hooks/pre-push", "ln onto a git hook"],
  ["dd if=/dev/null of=.git/hooks/pre-push", "dd onto a git hook"],
  ["sed -i 's/kit/true/' .git/hooks/pre-commit", "sed onto a git hook"],
  ["sudo cp /dev/null .git/hooks/pre-push", "cp onto a git hook"],
  ["sh -c 'echo exit 0 > .git/hooks/pre-push'", "a redirect onto a git hook"],
  ["mv x .git/hooks/pre-push", "mv on a git hook"],
];

describe("install gate: commands that skip the git hooks", () => {
  for (const [command, named] of BYPASSES) {
    it(`names it: ${command}`, () => {
      assert.equal(gitHookBypass(command), named);
    });
  }

  for (const command of [
    "git commit -am x",
    'git commit -m "drop the -n flag"',
    "git commit -mn",
    "git commit -m x -- --no-verify",
    // Text of the option before it, as git reads it.
    "git commit --message --no-verify",
    "git commit -am --no-verify",
    "git commit -Skey.1n -m x",
    "git merge -m --no-verify topic",
    "git push -o --no-verify origin topic",
    "git config --get core.hooksPath",
    "git -c core.hooksPath=/dev/null clone https://github.com/o/r",
    "git -c core.hooksPath= status",
    "git log --no-verify",
    "git status",
    "echo HUSKY=0",
    "npm test && git commit -m ok",
    "rm -rf node_modules",
    "cat .git/hooks/pre-push",
    "ls .git/hooks",
    "cp .git/hooks/pre-push /tmp/backup",
    "cat .git/hooks/pre-push > /tmp/backup",
    "echo hi > notes.txt",
    "echo 'see > .git/hooks/pre-push' > notes.txt",
    "git commit -m 'a > .git/hooks/x'",
    "sed -n 1p .git/hooks/pre-push",
    "echo x > .husky/pre-commit",
    "ls 2>&1 .git/hooks",
  ]) {
    it(`leaves an ordinary command alone: ${command}`, () => {
      assert.equal(gitHookBypass(command), null);
    });
  }

  it("blocks in the gate itself, before any registry request, and names the agent's step", async () => {
    const verdict = await decideBashGate("git commit --no-verify -m x");
    assert.ok(verdict.block);
    assert.match(verdict.reason, /skips the repository's git hooks \(git commit --no-verify\)/);
    assert.equal(verdict.refusal, "git hook bypass");
    assert.match(withNextStep(verdict.reason, verdict.refusal, ". "), /Drop the flag/);
    assert.deepEqual(verdict.checked, []);
  });

  it("does not block a commit that runs the hooks", async () => {
    assert.equal((await decideBashGate("git commit -m ok")).block, false);
  });
});
