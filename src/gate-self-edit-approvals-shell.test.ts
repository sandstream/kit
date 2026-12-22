import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { symlinkSync } from "node:fs";
import { join } from "node:path";
import { approvalCommandRefusal } from "./gate-self-edit-approvals-shell.js";
import { approvalRepository } from "./gate-self-edit-approvals.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

let base = "";
let repo = "";
before(() => ({ base, repo } = approvalRepository()));
after(() => rmTemp(base));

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

  it("follows a linked directory", { skip: process.platform === "win32" && "symlinks" }, () => {
    symlinkSync(join(repo, ".claude"), join(repo, "alias"));
    assert.notEqual(approvalCommandRefusal("echo x > alias/approvals.yml", repo), null);
  });

  it("stays linear on a long command and on many wildcards", () => {
    const start = Date.now();
    approvalCommandRefusal(`rm ${"*a".repeat(5000)}`, repo);
    approvalCommandRefusal(`rm ${"{a,b}".repeat(5000)}`, repo);
    approvalCommandRefusal(`python3 -c "${"open('CODEOWNERS'".repeat(3000)}"`, repo);
    assert.ok(Date.now() - start < 2000, `${Date.now() - start} ms`);
  });
});
