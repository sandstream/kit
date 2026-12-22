import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

/** A repository that holds every file that says who must approve, and a scratch directory beside it. */
export function approvalRepository(): { base: string; repo: string } {
  const base = mkdtempSync(join(tmpdir(), "kit-approval-files-"));
  const repo = join(base, "repo");
  const files: Record<string, string> = {
    ".git/HEAD": "ref: refs/heads/topic\n",
    ".claude/approvals.yml": "rules: []\n",
    ".claude/classifiers/risk.md": "x\n",
    ".claude/settings.json": "{}\n",
    ".github/CODEOWNERS": "* @team\n",
    CODEOWNERS: "* @team\n",
    "docs/CODEOWNERS": "* @team\n",
    "docs/guide.md": "x\n",
    "services/billing/.claude/approvals.yaml": "rules: []\n",
    "test/fixtures/CODEOWNERS": "* @x\n",
    "../scratch/approvals.yml": "rules: []\n",
    "../scratch/.claude/approvals.yml": "rules: []\n",
  };
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, name)), { recursive: true });
    writeFileSync(join(repo, name), text);
  }
  return { base, repo };
}
