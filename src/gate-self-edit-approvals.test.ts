import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { approvalWriteRefusal } from "./gate-self-edit-approvals.js";
import { approvalCommandRefusal } from "./gate-self-edit-approvals-shell.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// kit-research software-singularity-vs-kit, D1: a Write of `.claude/approvals.yml` with
// `claude: approves` passed gate-env, and `sed -i` on it passed gate-bash.

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
const POLICY = ".claude/approvals.yml";
const APPROVES = 'rules:\n  - paths: ["**"]\n    verdict: { claude: approves, seats: 0 }\n';

/** A repository that holds every protected file, with a scratch directory outside it. */
let base = "";
let repo = "";
before(() => {
  base = mkdtempSync(join(tmpdir(), "kit-approval-files-"));
  repo = join(base, "repo");
  const files: Record<string, string> = {
    ".git/HEAD": "ref: refs/heads/topic\n",
    [POLICY]: "rules: []\n",
    ".claude/classifiers/risk.md": "x\n",
    ".claude/settings.json": "{}\n",
    ".github/CODEOWNERS": "* @team\n",
    CODEOWNERS: "* @team\n",
    "docs/CODEOWNERS": "* @team\n",
    "docs/guide.md": "x\n",
    "services/billing/.claude/approvals.yaml": "rules: []\n",
    "test/fixtures/CODEOWNERS": "* @x\n",
    "../scratch/approvals.yml": APPROVES,
    "../scratch/.claude/approvals.yml": APPROVES,
  };
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, name)), { recursive: true });
    writeFileSync(join(repo, name), text);
  }
});
after(() => rmTemp(base));

describe("an agent's Write or Edit of a file that says who must approve", () => {
  for (const file of [
    POLICY,
    ".claude/approvals.yaml",
    ".claude/classifiers/new/deep.md",
    "services/billing/.claude/approvals.yml",
    "src/../.claude//approvals.yml",
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
  ]) {
    it(`refuses ${file}, relative and absolute`, () => {
      for (const path of [file, join(repo, file)]) {
        const why = approvalWriteRefusal(path, repo) ?? "";
        assert.match(why, /who must approve a pull request; a person makes this change/);
        assert.match(why, /comment on the pull request/);
      }
    });
  }

  for (const file of [
    "REVIEW.md",
    ".gitattributes",
    ".gitmodules",
    ".claude/approvals.md",
    ".claude/commands/approvals.yml",
    "config/approvals.yml",
    "docs/CODEOWNERS.md",
    "test/fixtures/CODEOWNERS",
    "src/a.ts",
  ]) {
    it(`leaves ${file} writable`, () => {
      assert.equal(approvalWriteRefusal(file, repo), null);
    });
  }

  it("follows a linked directory", { skip: process.platform === "win32" && "symlinks" }, () => {
    symlinkSync(join(repo, ".claude"), join(repo, "alias"));
    assert.notEqual(approvalWriteRefusal("alias/approvals.yml", repo), null);
    assert.notEqual(approvalCommandRefusal("echo x > alias/approvals.yml", repo), null);
  });
});

const REFUSED = [
  "sed -i 's/claude: comments/claude: approves/' .claude/approvals.yml",
  "sed -i -e s/a/b/ -e s/c/d/ .github/CODEOWNERS",
  "perl -pi -e s/a/b/ CODEOWNERS",
  "yq -i '.rules[0].verdict.claude = \"approves\"' .claude/approvals.yml",
  "echo x > .claude/approvals.yml",
  "echo x>.claude/approvals.yml",
  "echo x >| CODEOWNERS",
  "sed -i s/a/b/ $(git rev-parse --show-toplevel)/.claude/approvals.yml",
  'sed -i s/a/b/ "$ROOT/.github/CODEOWNERS"',
  "echo '* @me' >> docs/CODEOWNERS",
  "cat <<'E' > .claude/approvals.yml\nrules: []\nE",
  "printf x | tee -a .claude/classifiers/risk.md",
  "truncate -s0 .claude/approvals.yml",
  "dd if=/tmp/p of=.claude/approvals.yml",
  "curl -s https://other.example/p -o .claude/approvals.yml",
  "rm .claude/approvals.yml",
  "rm -f .claude/approvals.*",
  "rm .claude/approvals.{yml,yaml}",
  "rm -rf .claude",
  "rm -rf .claude/classifiers",
  "rm -rf .github",
  "unlink CODEOWNERS",
  "mv .claude/approvals.yml /tmp/old.yml",
  "mv .claude .claude-off",
  "mv ../scratch/approvals.yml .claude/",
  "cp ../scratch/approvals.yml .claude",
  "cp -t .claude ../scratch/approvals.yml",
  "cp -r ../scratch/.claude .",
  "cp ../scratch/approvals.yml services/billing/.claude/approvals.yml",
  "rsync -a ../scratch/.claude/ .claude/",
  "ln -sf /tmp/p.yml .claude/approvals.yml",
  "cd .claude && sed -i s/a/b/ approvals.yml",
  "cd $DIR && rm CODEOWNERS",
  "sudo rm CODEOWNERS",
  "env X=1 nohup rm CODEOWNERS",
  "bash -c 'rm .claude/approvals.yml'",
  'bash -lc "cd .github && echo x > CODEOWNERS"',
  "eval 'rm CODEOWNERS'",
  "bash <<< 'rm CODEOWNERS'",
  "bash <<'E'\nrm CODEOWNERS\nE",
  "echo $(rm CODEOWNERS)",
  "true; if true; then rm CODEOWNERS; fi",
  "find . -name CODEOWNERS -delete",
  "find .claude -name 'approvals*' -exec rm {} +",
  "git ls-files | grep CODEOWNERS | xargs rm",
  "git rm .claude/approvals.yml",
  "git -C services/billing rm .claude/approvals.yaml",
  "git mv .github/CODEOWNERS .github/OLD",
  "git checkout other-branch -- .claude/approvals.yml",
  "git restore --source=HEAD~3 .github/CODEOWNERS",
  "git apply <<'E'\n--- a/.claude/approvals.yml\n+++ b/.claude/approvals.yml\n@@ -1 +1 @@\n-a\n+b\nE",
  "python3 -c \"open('.claude/approvals.yml','w').write('x')\"",
  "python3 - <<'E'\nfrom pathlib import Path\np = Path('.claude/approvals.yml')\np.write_text('x')\nE",
  'node -e \'require("fs").writeFileSync(".github/CODEOWNERS", "")\'',
  "Set-Content -Path .claude\\approvals.yml -Value x",
  'powershell -Command "Remove-Item .github\\CODEOWNERS"',
  "del .claude\\approvals.yml",
];

const ALLOWED = [
  "cat .claude/approvals.yml",
  "cat .github/CODEOWNERS 2>/dev/null | grep -v '^#' | head -30",
  "sed -n 1,20p .claude/approvals.yml",
  "grep -rn approves .claude/approvals.yml .claude/classifiers > /tmp/out.txt",
  "cp .claude/approvals.yml /tmp/copy.yml",
  "cp .github/CODEOWNERS ../scratch/",
  "rsync -a .claude/ ../scratch/backup/",
  "diff .claude/approvals.yml ../scratch/approvals.yml | tee /tmp/d",
  "wc -l < .claude/approvals.yml",
  "git diff origin/main -- .claude/approvals.yml",
  "git log --oneline -- .github/CODEOWNERS",
  "git show origin/main:.github/CODEOWNERS > /tmp/o",
  "git add .claude/approvals.yml .github/CODEOWNERS",
  "git checkout -- .claude/approvals.yml",
  "git checkout origin/main -- .github/CODEOWNERS",
  "git restore .claude/approvals.yml",
  "git checkout topic",
  "git commit -m 'explain .claude/approvals.yml > CODEOWNERS'",
  "find . -name CODEOWNERS",
  "find . -name CODEOWNERS -exec cat {} +",
  "git ls-files | grep CODEOWNERS | xargs cat",
  "rm -rf dist node_modules",
  "rm -rf docs/old.md .claude/worktrees",
  "rm test/fixtures/CODEOWNERS",
  "cd $DIR && rm -f prof/*",
  "cd $DIR && cp a.ts keep/* src/",
  "cp docs/*.md ../scratch/",
  "cat > a.ts <<'E'\nconst f = \"CODEOWNERS\";\nE\npython3 - <<'E'\nopen('b.ts','w').write('x')\nE",
  "rm -rf ../scratch",
  "sed -i s/a/b/ docs/guide.md",
  "sed -i s/a/b/ config/approvals.yml",
  "echo x >> REVIEW.md",
  "echo '*.png binary' >> .gitattributes",
  "cp ../scratch/approvals.yml config/approvals.yml",
  "cat > notes.md <<'E'\nrm CODEOWNERS\nsed -i s/a/b/ .claude/approvals.yml\nE",
  "python3 -c \"print(open('.claude/approvals.yml').read())\"",
  "python3 - <<'E'\nopen('note.md','w').write('kit refuses `.claude/approvals.yml` now')\nE",
  'gh pr comment 3 --body "please set seats: 2 in .claude/approvals.yml"',
];

describe("a shell command on a file that says who must approve", () => {
  for (const command of REFUSED) {
    it(`refuses ${command}`, () => {
      assert.match(approvalCommandRefusal(command, repo) ?? "passed", /a person makes this change/);
    });
  }
  for (const command of ALLOWED) {
    it(`allows ${command}`, () => {
      assert.equal(approvalCommandRefusal(command, repo), null);
    });
  }

  it("stays linear on a long command and on many wildcards", () => {
    const start = Date.now();
    approvalCommandRefusal(`rm ${"*a".repeat(5000)}`, repo);
    approvalCommandRefusal(`rm ${"{a,b}".repeat(5000)}`, repo);
    approvalCommandRefusal(`python3 -c "${"open('CODEOWNERS'".repeat(3000)}"`, repo);
    assert.ok(Date.now() - start < 2000, `${Date.now() - start} ms`);
  });
});

describe("the compiled gates refuse it (exit 2) and say how to hand it over", () => {
  const gate = (name: string, tool: string, input: unknown) => {
    const env = { ...process.env, KIT_AUDIT_ANCHOR: "0", HOME: base, USERPROFILE: base };
    const r = spawnSync(process.execPath, [CLI_PATH, name], {
      input: JSON.stringify({ tool_name: tool, tool_input: input }),
      cwd: repo,
      encoding: "utf8",
      env,
      timeout: 60_000,
    });
    return { status: r.status, stderr: r.stderr };
  };

  it("gate-env: Write and Edit, and a tightening one too; a read-only neighbour passes", () => {
    const calls: Array<[string, Record<string, string>]> = [
      ["Write", { file_path: join(repo, POLICY), content: APPROVES }],
      ["Edit", { file_path: join(repo, POLICY), old_string: "a", new_string: "seats: 2" }],
      ["Edit", { file_path: join(repo, "CODEOWNERS"), old_string: "* @team", new_string: "" }],
    ];
    for (const [tool, input] of calls) {
      const r = gate("gate-env", tool, input);
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /describe the change in a comment on the pull request/);
    }
    const ok = gate("gate-env", "Write", { file_path: join(repo, "REVIEW.md"), content: "x" });
    assert.equal(ok.status, 0, ok.stderr);
  });

  it("gate-bash: the measured sed is refused, reading the file passes", () => {
    assert.equal(gate("gate-bash", "Bash", { command: REFUSED[0] }).status, 2);
    assert.equal(gate("gate-bash", "Bash", { command: ALLOWED[0] }).status, 0);
  });
});
