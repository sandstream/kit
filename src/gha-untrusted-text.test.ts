import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { auditWorkflow } from "./gha-audit.js";
import {
  S1_RUN,
  S2_GEMINI_TAG,
  S3_GEMINI_SHA,
  S4_GEMINI_YOLO,
  S5_CLAUDE,
  S6_CODEX,
} from "./gha-agent-shapes.test-support.js";

const untrusted = (wf: string) =>
  auditWorkflow(wf, "wf.yml").filter((r) => r.name.startsWith("untrusted text"));
const rows = (wf: string) =>
  untrusted(wf).map((r) => [r.name.replace(" (wf.yml)", ""), r.detail.split(": ")[0]]);

describe("gha-audit: untrusted event text (D1)", () => {
  it("flags issue text in run:, high, CWE-78, with each line", () => {
    assert.deepEqual(rows(S1_RUN), [
      ["untrusted text in run: github.event.issue.title, job triage", "wf.yml:7"],
      ["untrusted text in run: github.event.issue.body, job triage", "wf.yml:9"],
    ]);
    const [row] = untrusted(S1_RUN);
    assert.equal(row.severity, "high");
    assert.equal(row.rule?.id, "CWE-78");
    assert.match(row.suggestion ?? "", /env/);
  });

  it("flags issue text in an agent step's env and in an agent action's inputs", () => {
    assert.deepEqual(rows(S2_GEMINI_TAG), [
      [
        "untrusted text in agent env ISSUE_TITLE: github.event.issue.title, job triage",
        "wf.yml:12",
      ],
      ["untrusted text in agent env ISSUE_BODY: github.event.issue.body, job triage", "wf.yml:13"],
    ]);
    assert.deepEqual(rows(S3_GEMINI_SHA), [
      ["untrusted text in agent env ISSUE_TITLE: github.event.issue.title, job triage", "wf.yml:9"],
      ["untrusted text in agent input prompt: github.event.issue.body, job triage", "wf.yml:11"],
    ]);
    assert.deepEqual(rows(S4_GEMINI_YOLO), [
      ["untrusted text in agent env ISSUE_TITLE: github.event.issue.title, job triage", "wf.yml:8"],
    ]);
    assert.deepEqual(rows(S5_CLAUDE), [
      ["untrusted text in agent input prompt: github.event.comment.body, job answer", "wf.yml:13"],
    ]);
    assert.deepEqual(rows(S6_CODEX), [
      ["untrusted text in agent env ISSUE_TITLE: github.event.issue.title, job fix", "wf.yml:10"],
      ["untrusted text in agent input prompt: github.event.issue.body, job fix", "wf.yml:13"],
    ]);
    const row = untrusted(S5_CLAUDE)[0];
    assert.equal(row.severity, "high");
    assert.equal(row.rule?.id, "CWE-1427");
    assert.match(row.detail, /claude agent as an action input/);
  });

  it("flags the discussion-body echo on a self-hosted runner (Shai-Hulud 2's shape)", () => {
    const wf =
      "on: discussion\njobs:\n  d:\n    runs-on: self-hosted\n    steps:\n      - run: echo ${{ github.event.discussion.body }}\n";
    assert.deepEqual(rows(wf), [
      ["untrusted text in run: github.event.discussion.body, job d", "wf.yml:6"],
    ]);
  });

  it("lists a repeat in the same job as more lines on one row", () => {
    const wf =
      "on: issues\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n      - run: echo ${{ github.event.issue.title }}\n";
    const [row] = untrusted(wf);
    assert.match(row.detail, /^wf\.yml:5 \(also line 6\): /);
  });

  it("does not flag the safe shapes", () => {
    const safe = [
      "on: issues",
      "jobs:",
      "  a:",
      "    if: contains(github.event.issue.title, 'bug')",
      "    steps:",
      "      - env:", // env of a step that runs no agent is the documented fix
      "          TITLE: ${{ github.event.issue.title }}",
      '        run: echo "$TITLE" ${{ github.event.issue.number }}',
      "      - uses: actions/github-script@v7",
      "        with:",
      "          script: console.log(context.payload.issue.title)",
      "      - uses: anthropics/claude-code-action@v1",
      "        with:",
      "          prompt: Read the issue with gh issue view ${{ github.event.issue.number }}",
    ].join("\n");
    assert.deepEqual(untrusted(safe), []);
  });
});

describe("gha-audit: untrusted event text in actions/github-script (CWE-94)", () => {
  it("flags event text in actions/github-script's script, the JavaScript it runs (CWE-94)", () => {
    const wf = [
      "on: issue_comment",
      "jobs:",
      "  reply:",
      "    steps:",
      "      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1",
      "        with:",
      "          github-token: ${{ secrets.GITHUB_TOKEN }}",
      "          script: |",
      '            const body = "${{ github.event.comment.body }}"',
      "            console.log(body)",
      "      - uses: 'Actions/GitHub-Script@v7'",
      "        with:",
      '          script: console.log("${{ github.head_ref }}")',
    ].join("\n");
    assert.deepEqual(rows(wf), [
      ["untrusted text in script: github.event.comment.body, job reply", "wf.yml:8"],
      ["untrusted text in script: github.head_ref, job reply", "wf.yml:13"],
    ]);
    const [row] = untrusted(wf);
    assert.equal(row.severity, "high");
    assert.equal(row.rule?.id, "CWE-94");
    assert.match(row.detail, /pasted into the actions\/github-script JavaScript before it runs/);
    assert.match(row.suggestion ?? "", /process\.env/);
  });
});
