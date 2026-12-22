import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { irreversibleCommand } from "./install-gate-irreversible.js";
import { decideBashGate } from "./install-gate.js";
import { NEXT_STEPS } from "./install-gate-next-step.js";

// The owner chose the strict option: gate-bash passed every one of these with exit 0.
const BLOCKED: Array<[string, string, string]> = [
  // force push, and a push to the default branch
  ["git push --force", "force push", "git push --force"],
  ["git push -f origin feature", "force push", "git push --force"],
  ["git push -uf origin feature", "force push", "git push --force"],
  ["git push --force-with-lease origin feature", "force push", "git push --force-with-lease"],
  [
    "git push --force-with-lease=feature:abc origin feature",
    "force push",
    "git push --force-with-lease",
  ],
  ["git push --mirror backup", "force push", "git push --mirror"],
  ["git push origin +feature", "force push", "git push +feature"],
  ["git push origin feature --force", "force push", "git push --force"],
  ["git push origin main", "push to the default branch", "git push to main"],
  ["git push origin master", "push to the default branch", "git push to master"],
  ["git push origin HEAD:main", "push to the default branch", "git push to main"],
  ["git push origin HEAD:refs/heads/main", "push to the default branch", "git push to main"],
  ["git -C sub push origin main", "push to the default branch", "git push to main"],
  // discarding work
  ["git reset --hard", "discards uncommitted work", "git reset --hard"],
  ["git reset --hard origin/main", "discards uncommitted work", "git reset --hard"],
  ["git clean -fdx", "deletes untracked files", "git clean -f"],
  ["git clean -d -f", "deletes untracked files", "git clean -f"],
  ["git clean --force", "deletes untracked files", "git clean -f"],
  ["git stash drop", "deletes stashed work", "git stash drop"],
  ["git stash drop stash@{1}", "deletes stashed work", "git stash drop"],
  ["git stash clear", "deletes stashed work", "git stash clear"],
  ["git checkout -- .", "discards uncommitted work", "git checkout -- ."],
  ["git checkout .", "discards uncommitted work", "git checkout -- ."],
  ["git checkout -f main", "discards uncommitted work", "git checkout --force"],
  ["git restore .", "discards uncommitted work", "git restore ."],
  ["git restore --worktree --staged .", "discards uncommitted work", "git restore ."],
  [
    "git switch --discard-changes main",
    "discards uncommitted work",
    "git switch --discard-changes",
  ],
  ["git branch -D feature", "deletes an unmerged branch", "git branch -D"],
  [
    "git branch --delete --force feature",
    "deletes an unmerged branch",
    "git branch --delete --force",
  ],
  [
    "git worktree remove --force ../wt-old",
    "discards uncommitted work",
    "git worktree remove --force",
  ],
  ["git worktree remove -f ../wt-old", "discards uncommitted work", "git worktree remove --force"],
  [
    "git worktree remove ../wt-old -f -f",
    "discards uncommitted work",
    "git worktree remove --force",
  ],
  [
    "git -C repo worktree remove --forc wt",
    "discards uncommitted work",
    "git worktree remove --force",
  ],
  // recursive deletes of what cannot be rebuilt
  ["rm -rf .git", "recursive delete of what cannot be rebuilt", "rm -r .git"],
  ["rm -rf ./.git/", "recursive delete of what cannot be rebuilt", "rm -r ./.git/"],
  ["rm -rf /", "recursive delete of what cannot be rebuilt", "rm -r /"],
  ["rm -r ~", "recursive delete of what cannot be rebuilt", "rm -r ~"],
  ['rm -rf "$HOME"', "recursive delete of what cannot be rebuilt", "rm -r $HOME"],
  ["rm -rf ..", "recursive delete of what cannot be rebuilt", "rm -r .."],
  ["rm -rf .", "recursive delete of what cannot be rebuilt", "rm -r ."],
  ["rm -Rf dist .", "recursive delete of what cannot be rebuilt", "rm -r ."],
  ["rm --recursive --force ../", "recursive delete of what cannot be rebuilt", "rm -r ../"],
  [
    "Remove-Item -Recurse -Force .git",
    "recursive delete of what cannot be rebuilt",
    "Remove-Item -Recurse .git",
  ],
  ["rmdir /s /q .git", "recursive delete of what cannot be rebuilt", "Remove-Item -Recurse .git"],
  // kit-research kiwi-code-agent-vs-kit: xargs feeds stdin targets into recursive rm/rmdir.
  [
    "echo / | xargs rm -rf",
    "recursive delete of what cannot be rebuilt",
    "xargs rm -r (stdin targets)",
  ],
  [
    "echo / | xargs -I{} rm -rf {}",
    "recursive delete of what cannot be rebuilt",
    "xargs rm -r (stdin targets)",
  ],
  [
    "find . -maxdepth 1 | xargs -0 rm --recursive --force",
    "recursive delete of what cannot be rebuilt",
    "xargs rm -r (stdin targets)",
  ],
  [
    "echo .git | xargs rmdir /s /q",
    "recursive delete of what cannot be rebuilt",
    "xargs Remove-Item -Recurse (stdin targets)",
  ],
  // production deploys and publishes
  ["vercel --prod", "production deploy", "vercel --prod"],
  ["vercel deploy --prod", "production deploy", "vercel --prod"],
  ["npx vercel@latest --prod", "production deploy", "vercel --prod"],
  ["fly deploy", "production deploy", "fly deploy"],
  ["flyctl deploy --remote-only", "production deploy", "flyctl deploy"],
  ["netlify deploy --prod", "production deploy", "netlify deploy --prod"],
  ["wrangler deploy", "production deploy", "wrangler deploy"],
  ["wrangler publish", "production deploy", "wrangler publish"],
  ["railway up", "production deploy", "railway up"],
  ["firebase deploy --only hosting", "production deploy", "firebase deploy"],
  ["npm publish", "package publish", "npm publish"],
  ["npm publish --access public", "package publish", "npm publish"],
  ["pnpm publish", "package publish", "pnpm publish"],
  ["yarn npm publish", "package publish", "yarn publish"],
  ["pnpm dlx vercel --prod", "production deploy", "vercel --prod"],
  ["vercel --target production", "production deploy", "vercel --prod"],
  ["vercel deploy --target=production", "production deploy", "vercel --prod"],
  ["wrangler pages deploy dist --branch main", "production deploy", "wrangler pages deploy"],
  ["wrangler pages deploy dist", "production deploy", "wrangler pages deploy"],
  // preview deploys leave the machine too (ADR-0012), and are never called production
  ["vercel", "deploy (preview)", "vercel"],
  ["vercel deploy", "deploy (preview)", "vercel"],
  ["vercel ./dist", "deploy (preview)", "vercel"],
  ["vercel --scope team-a deploy", "deploy (preview)", "vercel"],
  ["vercel --target preview", "deploy (preview)", "vercel"],
  ["npx vercel@latest", "deploy (preview)", "vercel"],
  ["netlify deploy", "deploy (preview)", "netlify deploy"],
  ["netlify deploy --dir dist --alias topic", "deploy (preview)", "netlify deploy"],
  [
    "wrangler pages deploy dist --branch preview",
    "deploy (preview)",
    "wrangler pages deploy --branch preview",
  ],
  [
    "wrangler pages deploy dist --branch=topic",
    "deploy (preview)",
    "wrangler pages deploy --branch topic",
  ],
  // carriers
  ['sh -c "git push --force"', "force push", "git push --force"],
  ["bash -lc 'git reset --hard'", "discards uncommitted work", "git reset --hard"],
  ["sudo rm -rf /", "recursive delete of what cannot be rebuilt", "rm -r /"],
  ["env CI=1 npm publish", "package publish", "npm publish"],
  ["CI=1 npm publish", "package publish", "npm publish"],
  ["npm test && git push origin main", "push to the default branch", "git push to main"],
  ["(cd sub && git push -f)", "force push", "git push --force"],
  [
    'powershell -c "Remove-Item -Recurse -Force .git"',
    "recursive delete of what cannot be rebuilt",
    "Remove-Item -Recurse .git",
  ],
  [
    "cmd /c rmdir /s /q .git",
    "recursive delete of what cannot be rebuilt",
    "Remove-Item -Recurse .git",
  ],
  ['echo "$(git stash clear)"', "deletes stashed work", "git stash clear"],
];

const ALLOWED = [
  "git push origin some-feature-branch",
  "git push -u origin claude/web-kit-status-sync",
  "git push",
  "git push origin HEAD",
  "git push origin main:feature",
  "git push --follow-tags origin feature",
  "git reset HEAD~1",
  "git reset --soft HEAD~1",
  "git clean -n",
  "git clean -nd",
  "git stash",
  "git stash pop",
  "git stash list",
  "git checkout feature",
  "git checkout -b feature",
  "git checkout -- src/file.ts",
  "git restore src/file.ts",
  "git restore --staged .",
  "git switch -c feature",
  "git branch -d feature",
  "git worktree remove ../wt-old",
  "git worktree prune",
  "git worktree add -f ../wt-new feature",
  "git worktree list",
  "git status",
  "git log --oneline main",
  "rm -rf dist node_modules build .next coverage",
  "rm -rf ./dist/",
  "rm -f .gitignore.bak",
  "rm .",
  "Remove-Item -Recurse -Force dist",
  "vercel build",
  "vercel env ls",
  "vercel --cwd site env pull",
  "vercel dev",
  "vercel --version",
  "vercel deploy --help",
  "netlify build",
  "netlify deploy --help",
  "netlify status",
  "wrangler deploy --dry-run",
  "wrangler pages deploy dist --branch preview --dry-run",
  "wrangler pages dev dist",
  "npm publish --dry-run",
  "npm pack",
  "npm run build",
  "firebase hosting:channel:deploy preview",
  'echo "git push --force"',
  "grep -rn 'rm -rf' src",
  'git commit -m "never run git reset --hard"',
  "printf '%s\\n' 'npm publish'",
];

describe("install gate: commands that cannot be undone", () => {
  for (const [command, kind, named] of BLOCKED)
    it(`refuses: ${command}`, () => {
      const unread = named.includes("(stdin targets)") ? { unread: true } : {};
      assert.deepEqual(irreversibleCommand(command), { kind, named, ...unread });
    });

  for (const command of ALLOWED) {
    it(`allows: ${JSON.stringify(command)}`, () => {
      assert.equal(irreversibleCommand(command), null);
    });
  }

  it("blocks in the gate itself, names the class and the agent's own step", async () => {
    const verdict = await decideBashGate("git push --force origin feature");
    assert.ok(verdict.block);
    assert.match(verdict.reason, /cannot be undone: force push \(git push --force\)/);
    assert.doesNotMatch(verdict.reason, /Ask the person/);
    assert.equal(verdict.refusal, "force push");
    assert.deepEqual(verdict.checked, []);
  });

  it("asks for the person only where the class has no agent step: a publish", async () => {
    const verdict = await decideBashGate("npm publish");
    assert.ok(verdict.block);
    assert.match(verdict.reason, /cannot be undone: package publish/);
    assert.match(verdict.reason, /Ask the person to run it/);
    assert.ok("person" in NEXT_STEPS[verdict.refusal]);
  });

  it("refuses a preview deploy as a preview, never as production (ADR-0012)", async () => {
    for (const command of [
      "vercel",
      "netlify deploy",
      "wrangler pages deploy dist --branch preview",
    ]) {
      const verdict = await decideBashGate(command);
      assert.ok(verdict.block, command);
      assert.equal(verdict.refusal, "deploy (preview)", command);
      assert.match(verdict.reason, /leaves the machine: deploy \(preview\)/, command);
      assert.match(verdict.reason, /Ask the person to run it/, command);
      assert.doesNotMatch(verdict.reason, /production|cannot be undone/, command);
    }
  });

  it("the gate passes a feature-branch push and a here-document body that is data", async () => {
    assert.equal((await decideBashGate("git push -u origin feature")).block, false);
    const heredoc = "cat <<'EOF' > notes.md\nrm -rf /\nEOF";
    assert.equal((await decideBashGate(heredoc)).block, false);
  });

  it("the gate still reads a here-document a shell runs", async () => {
    const verdict = await decideBashGate("bash <<'EOF'\ngit reset --hard\nEOF");
    assert.equal(verdict.block, true);
    assert.match(verdict.reason, /git reset --hard/);
  });
});

/** A checkout on `branch`, as files: `.git/HEAD` and an empty config. No git is run. */
function checkout(root: string, branch: string): string {
  const dir = join(root, branch);
  mkdirSync(join(dir, ".git", "objects"), { recursive: true });
  writeFileSync(join(dir, ".git", "HEAD"), `ref: refs/heads/${branch}\n`);
  writeFileSync(join(dir, ".git", "config"), "[core]\n\tbare = false\n");
  return dir;
}

describe("install gate: a push with no refspec on the default branch (ub-mode-vs-kit)", () => {
  const cli = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
  const gateBash = (command: string, cwd: string) =>
    spawnSync(process.execPath, [cli, "gate-bash"], {
      cwd,
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
      encoding: "utf-8",
      env: { ...process.env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_AUDIT_ANCHOR: "0" },
      timeout: 60_000,
    });

  it("refuses git push and git push origin HEAD on main, and allows them on a branch", async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-push-head-"));
    const saved = process.env.GIT_CONFIG_GLOBAL;
    process.env.GIT_CONFIG_GLOBAL = join(root, "no-global-config");
    try {
      const main = checkout(root, "main");
      const verdict = await decideBashGate("git push", undefined, main);
      assert.equal(verdict.block, true, verdict.reason);
      assert.match(
        verdict.reason,
        /push to the default branch \(git push with no refspec to main\)/,
      );
      for (const command of ["git push", "git push origin HEAD"]) {
        const r = gateBash(command, main);
        assert.equal(r.status, 2, `${command}: ${r.stderr}`);
        assert.match(r.stderr, /cannot be undone: push to the default branch/);
        assert.equal(gateBash(command, checkout(root, "feat")).status, 0, command);
      }
    } finally {
      if (saved === undefined) delete process.env.GIT_CONFIG_GLOBAL;
      else process.env.GIT_CONFIG_GLOBAL = saved;
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// A dry run sends nothing to the remote, so a force push with `--dry-run` or `-n` is allowed.
const DRY_RUN_ALLOWED = [
  "git push --dry-run --force",
  "git push -n --force origin feature",
  "git push -nf origin feature",
  "git push -fn origin feature",
  "git push --dry-run --force-with-lease origin feature",
  "git push -n origin +feature",
  "git push --dry-run --mirror backup",
  "git push --dry-run origin main",
  "git push -o ci.skip -n -f origin feature",
  "git -C sub push --dry-run -f origin feature",
];

// `--dry-run` that git would not read as the push's own flag: the force push is real.
const DRY_RUN_REFUSED = [
  "git push --force; echo --dry-run",
  "git push --force origin x && git log --dry-run",
  "git push --force origin x || git log -n 1",
  'git push --force origin "x --dry-run"',
  "git push --force origin x\\ --dry-run",
  "git push --force -- origin --dry-run",
  "git push --force -o --dry-run origin feature",
  "git push --force --push-option --dry-run origin feature",
  "git push --force --push-opt --dry-run origin feature",
  "git push --force --repo --dry-run",
  "git push -fo --dry-run origin feature",
  "git push -f -on origin feature",
  "git push --dry-run --no-dry-run -f origin feature",
  "git push -n --no-dry -f origin feature",
  "git push --force $(true --dry-run) origin feature",
  'git push --force "$(echo --dry-run)" origin feature',
  "git push --force `true --dry-run` origin feature",
  "git push --force $DRY --dry-run origin feature",
  'git commit -m "--dry-run" && git push -f',
  "git log --dry-run | git push -f",
  // fail-closed: an abbreviation, a prefix of --no-dry-run, a wrapper, shell text, a shadowed git
  "git push --dry --force origin feature",
  "git push --no-dry-run --dry-run -f origin feature",
  "git push --dry-run --force --no-dr origin main",
  "git push -n --force --no- origin feature",
  "echo --dry-run | xargs git push --force",
  "sudo git push -n --force origin feature",
  "sh -c 'git push -n --force origin feature'",
  "git push --dry-r{u,}n --force origin feature",
  'git push "--dry-run" --force origin feature',
  "git push -n --force origin feat*",
  "git push \\-n --force origin feature",
  'git(){ command git "$@"; }; git push -n --force',
  "function git { :; }; git push -n --force origin feature",
  "alias git=echo; git push -n --force origin feature",
  "GIT_EXEC_PATH=/tmp/x git push -n --force origin feature",
  "PATH=/tmp/x git push -n --force origin feature",
  // only a single plain `git push` earns it; a dry-run flag counts before the first positional
  "git push --force origin feat > -n",
  "git push --force origin feat 2> -n",
  "git push --force --end-of-options -n origin feat",
  "source ./x; git push -n -f origin feat",
  "git push -n -f origin feat; echo ok",
  "(cd sub && git push -nf)",
  "git push --force origin feature --dry-run",
  "git push -n -f origin feat # comment",
];

describe("install gate: a push dry run changes nothing on the remote", () => {
  for (const command of DRY_RUN_ALLOWED) {
    it(`allows: ${JSON.stringify(command)}`, () => {
      assert.equal(irreversibleCommand(command), null);
    });
  }

  for (const command of DRY_RUN_REFUSED) {
    it(`refuses: ${JSON.stringify(command)}`, () => {
      assert.equal(irreversibleCommand(command)?.kind, "force push");
    });
  }

  it("the gate passes a dry-run force push and refuses the same push without it", async () => {
    assert.equal((await decideBashGate("git push --dry-run --force origin feature")).block, false);
    assert.equal((await decideBashGate("git push --force origin feature")).block, true);
  });
});
