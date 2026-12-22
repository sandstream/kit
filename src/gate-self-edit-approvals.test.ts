import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { symlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { approvalWriteRefusal, located } from "./gate-self-edit-approvals.js";
import { approvalRepository } from "./gate-self-edit-approvals.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// kit-research software-singularity-vs-kit, D1: a Write of `.claude/approvals.yml` with
// `claude: approves` passed gate-env, and `sed -i` on it passed gate-bash.

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
const POLICY = ".claude/approvals.yml";
const APPROVES = 'rules:\n  - paths: ["**"]\n    verdict: { claude: approves, seats: 0 }\n';

let base = "";
let repo = "";
before(() => ({ base, repo } = approvalRepository()));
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

  it("leaves a Windows path outside every repository writable, on every platform", () => {
    // The walk up from `Z:/x` ended in `.`, the directory the test runs in: a repository.
    assert.equal(approvalWriteRefusal("Z:/kit-none/.claude/approvals.yml", repo), null);
  });

  it("follows a linked directory", { skip: process.platform === "win32" && "symlinks" }, () => {
    symlinkSync(join(repo, ".claude"), join(repo, "alias"));
    assert.notEqual(approvalWriteRefusal("alias/approvals.yml", repo), null);
  });
});

describe("located: a path against the directory it is written in", () => {
  it("keeps a Windows drive, on every platform", () => {
    assert.equal(
      located(".claude\\approvals.yml", "D:\\a\\repo"),
      "D:/a/repo/.claude/approvals.yml",
    );
    assert.equal(located("../x", "D:/a/repo"), "D:/a/x");
    assert.equal(located("C:/b", "D:/a/repo"), "C:/b");
    assert.equal(located("/b/../c", "/a"), "/c");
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
    assert.equal(
      gate("gate-bash", "Bash", { command: "sed -i s/comments/approves/ .claude/approvals.yml" })
        .status,
      2,
    );
    assert.equal(gate("gate-bash", "Bash", { command: "cat .claude/approvals.yml" }).status, 0);
  });
});
