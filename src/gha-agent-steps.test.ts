import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  agentAction,
  parseSteps,
  runAgent,
  stepAgent,
  untrustedFields,
} from "./gha-agent-steps.js";
import { S2_GEMINI_TAG, S4_GEMINI_YOLO } from "./gha-agent-shapes.test-support.js";

describe("untrustedFields", () => {
  it("names text an outsider writes, inside ${{ }} only", () => {
    const text =
      "${{ github.event.issue.title }} ${{ github.event.pull_request.head.ref }} " +
      "${{ github.head_ref }} ${{ github.event.commits[0].message }} ${{ toJSON(github.event) }} " +
      "github.event.discussion.body";
    assert.deepEqual(untrustedFields(text), [
      "github.event.issue.title",
      "github.event.pull_request.head.ref",
      "github.head_ref",
      "github.event.commits[0].message",
      "toJSON(github.event)",
    ]);
  });

  it("does not name ids, SHAs or numbers", () => {
    const text =
      "${{ github.event.issue.number }} ${{ github.event.pull_request.head.sha }} " +
      "${{ github.event.issue.title_length }} ${{ secrets.X }} ${{ github.sha }}";
    assert.deepEqual(untrustedFields(text), []);
  });
});

describe("parseSteps", () => {
  it("reads job, line, uses, with and env of each step", () => {
    const steps = parseSteps(S2_GEMINI_TAG);
    assert.deepEqual(
      steps.map((s) => [s.job, s.line, s.uses]),
      [
        ["triage", 9, "actions/checkout@v4"],
        ["triage", 10, "google-github-actions/run-gemini-cli@v0"],
      ],
    );
    assert.deepEqual(
      steps[1].env.map((e) => [e.key, e.line]),
      [
        ["ISSUE_TITLE", 12],
        ["ISSUE_BODY", 13],
      ],
    );
    const settings = steps[1].with.find((w) => w.key === "settings");
    assert.equal(settings?.line, 16);
    assert.match(settings?.value ?? "", /run_shell_command\(echo\)/);
  });

  it("reads a run step whose env comes first, and a block run with its lines", () => {
    const [, gemini] = parseSteps(S4_GEMINI_YOLO);
    assert.equal(gemini.line, 7);
    assert.equal(gemini.run[0].line, 9);
    const block = parseSteps(
      "on: push\njobs:\n  a:\n    steps:\n      - run: |\n          one\n          two\n",
    );
    assert.deepEqual(block[0].run, [
      { line: 6, text: "one" },
      { line: 7, text: "two" },
    ]);
  });

  it("does not read `steps:` written inside a prompt as more steps", () => {
    const wf = [
      "on: issues",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: anthropics/claude-code-action@v1",
      "        with:",
      "          prompt: |",
      "            steps:",
      "              - run: echo ${{ github.event.issue.title }}",
    ].join("\n");
    assert.equal(parseSteps(wf).length, 1);
  });
});

describe("agent steps", () => {
  it("knows the agent actions by repository, any ref", () => {
    assert.equal(agentAction("anthropics/claude-code-action@v1"), "claude");
    assert.equal(agentAction(`openai/codex-action@${"b".repeat(40)}`), "codex");
    assert.equal(agentAction("google-github-actions/run-gemini-cli@v0"), "gemini");
    assert.equal(agentAction("actions/checkout@v4"), null);
  });

  it("reads agent CLIs through the gate's carriers", () => {
    assert.equal(runAgent("npx @google/gemini-cli --yolo -p x"), "gemini");
    assert.equal(runAgent("env A=1 claude -p hi"), "claude");
    assert.equal(runAgent('echo "claude is great"'), null);
    assert.equal(stepAgent(parseSteps(S4_GEMINI_YOLO)[1]), "gemini");
    assert.equal(stepAgent(parseSteps(S4_GEMINI_YOLO)[0]), null);
  });
});
