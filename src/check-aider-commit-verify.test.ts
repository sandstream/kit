/**
 * Aider skips git hooks unless `git-commit-verify` is on. Fixture facts are from Aider-AI/aider at
 * 5dc9490bb35f9729ef2c95d00a19ccd30c26339c: `aider/args.py:491-496` (default False) and
 * `aider/repo.py:278-279` (`--no-verify` appended when false).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { aiderCommitVerify, checkAiderCommitVerify } from "./check-aider-commit-verify.js";
import type { SourceEvidence } from "./reported-source-evidence.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function dirs(): { root: string; home: string } {
  return {
    root: mkdtempSync(join(tmpdir(), "kit-aider-")),
    home: mkdtempSync(join(tmpdir(), "kit-aider-home-")),
  };
}

type AiderCheck = ReturnType<typeof checkAiderCommitVerify>[number];

function expectWarning(row: AiderCheck, evidence: SourceEvidence) {
  assert.equal(row.status, "warn");
  assert.equal(row.severity, "medium");
  assert.equal(row.hasFindings, true);
  assert.equal(row.expectedLocatedFindingCount, Number(evidence.status === "located"));
  assert.equal(row.expectedReportedFindingCount, Number(evidence.status === "missing"));
  assert.deepEqual(row.findingSources, [{ severity: "medium", evidence }]);
  assert.equal(row.scanIncomplete, undefined);
}

function expectGap(row: AiderCheck, status: "unavailable" | "partial") {
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, status);
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.hasFindings, undefined);
  assert.equal(row.findingSources, undefined);
  assert.doesNotMatch(row.detail, /commits with --no-verify|runs git hooks/);
}

describe("aiderCommitVerify", () => {
  it("reads YAML 1.1 booleans and ignores comments", () => {
    assert.equal(aiderCommitVerify("git-commit-verify: true\n"), true);
    assert.equal(aiderCommitVerify("git-commit-verify: yes # hooks\n"), true);
    assert.equal(aiderCommitVerify("git-commit-verify: false\n"), false);
    assert.equal(aiderCommitVerify("model: x\n"), undefined);
    assert.equal(aiderCommitVerify("# git-commit-verify: true\n"), undefined);
    assert.equal(aiderCommitVerify("git-commit-verify: true\ngit-commit-verify: []\n"), undefined);
    assert.equal(aiderCommitVerify("\uFEFFgit-commit-verify: true\n"), undefined);
    assert.equal(aiderCommitVerify('git-commit-verify: "true\n'), true);
  });
});

describe("checkAiderCommitVerify", () => {
  it("warns when a repo has Aider config without git-commit-verify", () => {
    const { root, home } = dirs();
    try {
      writeFileSync(join(root, ".aider.conf.yml"), "read:\n  - CONVENTIONS.md\n");
      const rows = checkAiderCommitVerify(root, home, {});
      assert.equal(rows.length, 1);
      expectWarning(rows[0], {
        status: "missing",
        reported: [{ pattern: "aider-git-commit-verify-default-disabled" }],
      });
      assert.match(rows[0].detail, /--no-verify/);
      assert.match(rows[0].suggestion ?? "", /git-commit-verify: true/);
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });

  it("passes when the repo config, the home config or the env turns it on", () => {
    const { root, home } = dirs();
    try {
      writeFileSync(join(root, ".aider.chat.history.md"), "");
      assert.equal(checkAiderCommitVerify(root, home, {})[0].status, "warn");
      assert.equal(
        checkAiderCommitVerify(root, home, { AIDER_GIT_COMMIT_VERIFY: "true" })[0].status,
        "pass",
      );
      writeFileSync(join(home, ".aider.conf.yml"), "git-commit-verify: true\n");
      assert.equal(checkAiderCommitVerify(root, home, {})[0].status, "pass");
      // the repo file outranks the home file
      writeFileSync(join(root, ".aider.conf.yml"), "git-commit-verify: false\n");
      assert.equal(checkAiderCommitVerify(root, home, {})[0].status, "warn");
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });

  it("gives no row when the repo shows no sign of Aider", () => {
    const { root, home } = dirs();
    try {
      assert.deepEqual(checkAiderCommitVerify(root, home, {}), []);
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });
});

describe("Aider permission evidence", () => {
  it("locates the effective repo key and the home fallback on physical lines", (t) => {
    const { root, home } = dirs();
    t.after(() => rmTemp(root));
    t.after(() => rmTemp(home));
    writeFileSync(join(root, ".aider.chat.history.md"), "");
    writeFileSync(join(home, ".aider.conf.yml"), "model: fixture\r\ngit-commit-verify: no\r\n");
    expectWarning(checkAiderCommitVerify(root, home, {})[0], {
      status: "located",
      locations: [
        { file: "~/.aider.conf.yml", line: 2, pattern: "aider-git-commit-verify-disabled" },
      ],
    });

    writeFileSync(
      join(root, ".aider.conf.yml"),
      [
        "\uFEFFgit-commit-verify: true",
        "",
        "# git-commit-verify: true",
        "git-commit-verify: off # fixture",
        "",
      ].join("\r\n"),
    );
    expectWarning(checkAiderCommitVerify(root, home, {})[0], {
      status: "located",
      locations: [
        { file: ".aider.conf.yml", line: 4, pattern: "aider-git-commit-verify-disabled" },
      ],
    });
  });

  it("keeps valid environment and repo values authoritative over lower read failures", (t) => {
    const { root, home } = dirs();
    t.after(() => rmTemp(root));
    t.after(() => rmTemp(home));
    mkdirSync(join(home, ".aider.conf.yml"));
    writeFileSync(join(root, ".aider.conf.yml"), "git-commit-verify: true\n");
    assert.equal(checkAiderCommitVerify(root, home, {})[0].status, "pass");
    expectWarning(checkAiderCommitVerify(root, home, { AIDER_GIT_COMMIT_VERIFY: "false" })[0], {
      status: "missing",
      reported: [{ pattern: "aider-git-commit-verify-env-disabled" }],
    });
  });
});

describe("Aider permission coverage", () => {
  it("reports an unavailable higher-priority config instead of assuming a setting", (t) => {
    const { root, home } = dirs();
    t.after(() => rmTemp(root));
    t.after(() => rmTemp(home));
    mkdirSync(join(root, ".aider.conf.yml"));
    writeFileSync(join(home, ".aider.conf.yml"), "git-commit-verify: true\n");
    const [row] = checkAiderCommitVerify(root, home, {});
    expectGap(row, "unavailable");
    assert.match(row.detail, /\.aider\.conf\.yml could not be read/);
    assert.equal(
      checkAiderCommitVerify(root, home, { AIDER_GIT_COMMIT_VERIFY: "true" })[0].status,
      "pass",
    );
  });

  it("reports invalid UTF-8 and a malformed effective key as partial coverage", (t) => {
    const { root, home } = dirs();
    t.after(() => rmTemp(root));
    t.after(() => rmTemp(home));
    writeFileSync(join(home, ".aider.conf.yml"), "git-commit-verify: true\n");
    const config = join(root, ".aider.conf.yml");
    const original = "git-commit-verify: false\n";

    writeFileSync(config, Buffer.concat([Buffer.from(original), Buffer.from([0xff])]));
    expectGap(checkAiderCommitVerify(root, home, {})[0], "partial");

    writeFileSync(config, original + "git-commit-verify: [fixture-invalid]\n");
    const [row] = checkAiderCommitVerify(root, home, {});
    expectGap(row, "partial");
    assert.doesNotMatch(row.detail, /fixture-invalid/);

    writeFileSync(config, original + 'git-commit-verify: "true\n');
    expectGap(checkAiderCommitVerify(root, home, {})[0], "partial");
  });
});
