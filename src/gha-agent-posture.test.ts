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

const rowsOf = (wf: string, prefix: string) =>
  auditWorkflow(wf, "wf.yml")
    .filter((r) => r.name.startsWith(prefix))
    .map((r) => [r.name.replace(" (wf.yml)", ""), r.detail.split(": ")[0]]);
const approvals = (wf: string) => rowsOf(wf, "agent with approvals off");
const token = (wf: string) => rowsOf(wf, "checkout keeps the job token");

describe("gha-audit: agent with approvals off on an outsider trigger (D2)", () => {
  it("flags Gemini, Claude Code and Codex, with the flag and its line", () => {
    assert.deepEqual(approvals(S2_GEMINI_TAG), [
      [
        "agent with approvals off: gemini settings: run_shell_command(echo), job triage",
        "wf.yml:16",
      ],
    ]);
    assert.deepEqual(approvals(S4_GEMINI_YOLO), [
      ["agent with approvals off: gemini --yolo, job triage", "wf.yml:9"],
    ]);
    assert.deepEqual(approvals(S5_CLAUDE), [
      [
        "agent with approvals off: claude claude_args: --dangerously-skip-permissions, job answer",
        "wf.yml:14",
      ],
    ]);
    assert.deepEqual(approvals(S6_CODEX), [
      ["agent with approvals off: codex sandbox: danger-full-access, job fix", "wf.yml:14"],
      ["agent with approvals off: codex safety-strategy: unsafe, job fix", "wf.yml:15"],
      [
        "agent with approvals off: codex --dangerously-bypass-approvals-and-sandbox, job fix",
        "wf.yml:16",
      ],
    ]);
    const row = auditWorkflow(S5_CLAUDE, "wf.yml").find((r) => r.name.startsWith("agent with"))!;
    assert.equal(row.severity, "high");
    assert.match(row.detail, /runs on issue_comment/);
  });

  it("reads Claude Code settings and other harnesses from the gate's table", () => {
    const wf = (step: string) => `on: issues\njobs:\n  a:\n    steps:\n${step}\n`;
    const settings =
      '      - uses: anthropics/claude-code-action@v1\n        with:\n          settings: \'{"permissions": {"defaultMode": "bypassPermissions"}}\'';
    assert.equal(approvals(wf(settings)).length, 1);
    assert.equal(approvals(wf("      - run: opencode run --auto 'fix it'")).length, 1);
    assert.equal(approvals(wf("      - run: copilot -p 'fix it' --allow-all-tools")).length, 1);
    assert.equal(approvals(wf("      - run: grok -p 'fix it' --always-approve")).length, 1);
    assert.deepEqual(approvals(wf("      - run: grok -p 'fix it'")), []);
  });

  it("does not flag approvals kept on, shell excluded, or a trigger only writers start", () => {
    assert.deepEqual(approvals(S3_GEMINI_SHA), [], "no tool allowlist with run_shell_command");
    const excluded = S2_GEMINI_TAG.replace('"core"', '"exclude"');
    assert.deepEqual(approvals(excluded), []);
    assert.deepEqual(approvals(S5_CLAUDE.replace("--dangerously-skip-permissions ", "")), []);
    const push = S5_CLAUDE.replace("issue_comment:", "push:");
    assert.deepEqual(approvals(push), []);
    assert.deepEqual(token(push), []);
  });
});

describe("gha-audit: agent with approvals off that can reach a secret, on any trigger (B333)", () => {
  const RUN = "      - run: claude -p 'fix' --dangerously-skip-permissions\n";
  const reach = (steps: string, job = "", top = "", on = "push") =>
    auditWorkflow(`on: ${on}\n${top}jobs:\n  a:\n${job}    steps:\n${steps}`, "wf.yml")
      .filter((r) => r.name.startsWith("agent with approvals off can reach secrets"))
      .map((r) => /in its reach: ([^.]+)\./.exec(r.detail)?.[1]);
  const env = (indent: string, name: string) =>
    `${indent}env:\n${indent}  X: \${{ secrets.${name} }}\n`;

  it("names a secret in the agent's step, its job or the workflow", () => {
    assert.deepEqual(reach(RUN + env("        ", "DEPLOY_KEY")), ["DEPLOY_KEY"]);
    assert.deepEqual(reach(RUN, env("    ", "NPM_TOKEN"), env("", "DEPLOY_KEY")), [
      "DEPLOY_KEY, NPM_TOKEN",
    ]);
    assert.equal(reach(RUN, env("    ", "NPM_TOKEN"), "", "schedule").length, 1);
  });

  it("does not count the agent's model key, another step's secret, or approvals kept on", () => {
    for (const key of ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CI_OPENAI_API_KEY"])
      assert.deepEqual(reach(RUN + env("        ", key)), [], key);
    const other = `      - run: ./deploy\n${env("        ", "DEPLOY_KEY")}`;
    assert.deepEqual(reach(RUN + other), []);
    assert.deepEqual(reach("      - run: claude -p 'fix'\n", env("    ", "DEPLOY_KEY")), []);
    // On an outsider trigger the high row already covers the job.
    assert.deepEqual(reach(RUN, env("    ", "DEPLOY_KEY"), "", "issues"), []);
  });
});

describe("gha-audit: checkout token beside an agent on an outsider trigger (D3)", () => {
  it("flags a default checkout in a job that runs an agent, medium, CWE-522", () => {
    assert.deepEqual(token(S2_GEMINI_TAG), [
      ["checkout keeps the job token beside an agent: job triage", "wf.yml:9"],
    ]);
    assert.deepEqual(token(S4_GEMINI_YOLO), [
      ["checkout keeps the job token beside an agent: job triage", "wf.yml:6"],
    ]);
    assert.deepEqual(token(S5_CLAUDE), [
      ["checkout keeps the job token beside an agent: job answer", "wf.yml:9"],
    ]);
    assert.deepEqual(token(S6_CODEX), [
      ["checkout keeps the job token beside an agent: job fix", "wf.yml:7"],
    ]);
    const row = auditWorkflow(S6_CODEX, "wf.yml").find((r) => r.name.startsWith("checkout"))!;
    assert.equal(row.severity, "medium");
    assert.equal(row.rule?.id, "CWE-522");
  });

  it("does not flag persist-credentials: false, a job without an agent, or no checkout", () => {
    const off = S5_CLAUDE.replace(
      "      - uses: actions/checkout@v4",
      "      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false",
    );
    assert.deepEqual(token(off), []);
    assert.deepEqual(token(S1_RUN), []);
    assert.deepEqual(token(S3_GEMINI_SHA), []);
  });
});
