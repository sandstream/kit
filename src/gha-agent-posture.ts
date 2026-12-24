/**
 * Coding agents in workflows an outsider can start: approvals off (D2), and a checkout that leaves
 * the job's token on disk beside the agent (D3).
 *
 * On `issues`, `issue_comment`, `discussion*`, `pull_request_target` or `workflow_run`, the person
 * who starts the run need not have write access, and the run holds the repository's secrets. An
 * agent there reads that person's text; with approvals off, what it is talked into runs unasked.
 * CVE-2026-85259's fixes were exactly these two controls: drop `run_shell_command` from the Gemini
 * allowlist, and `persist-credentials: false` on `actions/checkout` (kit-research
 * `gemini-cli-actions-cve-2026-85259-vs-kit` D2, D3).
 *
 * Approvals off is read with the gate's own table (`nestedAgentBypass`, src/nested-agent-bypass.ts),
 * so CI and a developer's machine agree on the flags: `claude --dangerously-skip-permissions`,
 * `codex --dangerously-bypass-approvals-and-sandbox`, `gemini --yolo` and the other harnesses it
 * lists, in `run:` and in the action inputs that carry CLI arguments (`claude_args`, `codex-args`).
 * Action inputs that set the mode directly: Codex `sandbox: danger-full-access` and
 * `safety-strategy: unsafe`, Claude Code `settings` with `bypassPermissions`, and `run_shell_command`
 * in the core or allowed tools of run-gemini-cli's `settings` (the action always runs `gemini --yolo`,
 * so every allowed tool runs unasked).
 *
 * On any other trigger, an agent with approvals off is reported (medium) when a secret is in its
 * reach (owner decision B333): a push, a schedule or a maintainer's own pull request still feeds it
 * text from dependencies, files and the web. In reach is a `secrets.*` in the agent step, in the
 * job outside its steps, or above `jobs:`. The agent's own model key is not counted: it cannot run
 * without one. A secret that only another step holds is not counted either. Pure.
 */
import type { SecurityCheckResult } from "./security-types.js";
import {
  OUTSIDER_TRIGGERS,
  agentAction,
  parseSteps,
  runCommands,
  stepAgent,
  type StepInput,
  type WorkflowStep,
} from "./gha-agent-steps.js";
import { stripComments, workflowTriggers } from "./gha-pwn.js";
import { parseJobs } from "./gha-skip-gate.js";
import { nestedAgentBypass } from "./nested-agent-bypass.js";

const APPROVALS_RULE = {
  id: "CWE-250",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/250.html",
  title: "Execution with Unnecessary Privileges",
};
const TOKEN_RULE = {
  id: "CWE-522",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/522.html",
  title: "Insufficiently Protected Credentials",
};

/** How to keep approvals on, per agent action. */
const ACTION_APPROVALS_ON: Record<string, string> = {
  claude:
    "drop the bypass from claude_args or settings, and pre-approve only the tools the job needs with --allowedTools",
  codex:
    "use sandbox: read-only or workspace-write and safety-strategy: drop-sudo (the default), and drop the bypass from codex-args",
  gemini:
    "remove run_shell_command from tools.core and tools.allowed (the action always runs gemini --yolo, so every allowed tool runs unasked), and use @google/gemini-cli 0.39.1 or later, which honours the allowlist under --yolo",
};

interface Off {
  agent: string;
  flag: string;
  line: number;
  approvalsOn: string;
}

const GEMINI_TOOL_LIST = /"(?:core|allowed|coreTools|allowedTools)"\s*:\s*\[([^\]]*)\]/g;

function geminiShell(settings: string): string | null {
  for (const [, list] of settings.matchAll(GEMINI_TOOL_LIST)) {
    const m = /run_shell_command(?:\([^)]*\))?/.exec(list);
    if (m) return m[0];
  }
  return null;
}

const asArgs = (v: string): string => v.replace(/[[\],]/g, " ").replace(/\s+/g, " ");

const cliArgs = (agent: string) => (value: string) =>
  nestedAgentBypass(`${agent} ${asArgs(value)}`)?.flag ?? null;
const exactly = (re: RegExp) => (value: string) => (re.test(value) ? value : null);

/** Per agent action, the inputs that can turn approvals off, and how to read each one. */
const OFF_INPUTS: Record<string, Record<string, (value: string) => string | null>> = {
  claude: {
    claude_args: cliArgs("claude"),
    settings: (v) => /bypassPermissions/i.exec(v)?.[0] ?? null,
  },
  codex: {
    "codex-args": cliArgs("codex"),
    sandbox: exactly(/^danger-full-access$/i),
    "safety-strategy": exactly(/^unsafe$/i),
  },
  gemini: { settings: geminiShell },
};

/** The approval-off value of one agent-action input, or null. */
function inputOff(agent: string, input: StepInput): string | null {
  const read = OFF_INPUTS[agent]?.[input.key.toLowerCase()];
  return read ? read(input.value.trim()) : null;
}

/** Each place this step turns its agent's approvals off. */
function approvalsOff(step: WorkflowStep): Off[] {
  const out: Off[] = [];
  for (const c of runCommands(step)) {
    const b = nestedAgentBypass(c.text);
    if (b) out.push({ agent: b.agent, flag: b.flag, line: c.line, approvalsOn: b.approvalsOn });
  }
  const agent = agentAction(step.uses);
  if (!agent) return out;
  for (const w of step.with) {
    const flag = inputOff(agent, w);
    const approvalsOn = ACTION_APPROVALS_ON[agent];
    if (flag) out.push({ agent, flag: `${w.key}: ${flag}`, line: w.line, approvalsOn });
  }
  return out;
}

function approvalRows(steps: WorkflowStep[], on: string, file: string): SecurityCheckResult[] {
  return steps.flatMap((step) =>
    approvalsOff(step).map((off) => ({
      category: "exposure" as const,
      name: `agent with approvals off: ${off.agent} ${off.flag}, job ${step.job} (${file})`,
      status: "warn" as const,
      severity: "high" as const,
      detail:
        `${file}:${off.line}: the workflow runs on ${on}, which a person without write access can ` +
        `start, and job ${step.job} runs the ${off.agent} agent with approvals off (${off.flag}): ` +
        "what that person's text talks it into runs unasked, with the job's secrets and token",
      suggestion: `${off.approvalsOn} If the job must stay unattended, run it on a trigger only maintainers start (a label, workflow_dispatch), and give it no secrets or write token it does not need`,
      rule: APPROVALS_RULE,
    })),
  );
}

const also = (lines: number[]): string =>
  lines.length ? ` (also line${lines.length > 1 ? "s" : ""} ${lines.join(", ")})` : "";

const isCheckout = (step: WorkflowStep): boolean => /^actions\/checkout@/i.test(step.uses);
const keepsToken = (step: WorkflowStep): boolean =>
  !step.with.some(
    (w) => w.key === "persist-credentials" && /^['"]?false['"]?$/i.test(w.value.trim()),
  );

function tokenRows(steps: WorkflowStep[], on: string, file: string): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const job of new Set(steps.map((s) => s.job))) {
    const inJob = steps.filter((s) => s.job === job);
    const agent = inJob.map(stepAgent).find(Boolean);
    const checkouts = inJob.filter((s) => isCheckout(s) && keepsToken(s));
    if (!agent || checkouts.length === 0) continue;
    rows.push({
      category: "exposure",
      name: `checkout keeps the job token beside an agent: job ${job} (${file})`,
      status: "warn",
      severity: "medium",
      detail:
        `${file}:${checkouts[0].line}${also(checkouts.slice(1).map((s) => s.line))}: ` +
        "actions/checkout writes the job's " +
        "GITHUB_TOKEN into .git/config unless persist-credentials is false, and the " +
        `${agent} agent in the same job runs on ${on}, which a person without write access can ` +
        "start: an agent talked into reading .git/config or running git push uses that token",
      suggestion:
        "add `persist-credentials: false` under `with:` of each actions/checkout in this job, and pass a token only to the step that needs it",
      rule: TOKEN_RULE,
    });
  }
  return rows;
}

/** The key an agent signs in to its own model with; it needs one to run at all. */
const MODEL_KEY =
  /^(?:\w*_)?(?:ANTHROPIC|CLAUDE|OPENAI|CODEX|GEMINI|GOOGLE_AI|CURSOR|COPILOT)(?:_\w+)?_(?:KEY|TOKEN)$/i;

/** The secrets named in `text`, without the agent's own model key. */
const secretsIn = (text: string): string[] =>
  [...text.matchAll(/\bsecrets\.([A-Za-z0-9_-]+)/g)]
    .map((m) => m[1])
    .filter((name) => !MODEL_KEY.test(name));

const stepText = (step: WorkflowStep): string =>
  [...step.env, ...step.with]
    .map((i) => i.value)
    .concat(step.run.map((r) => r.text))
    .join("\n");

/** Agent steps with approvals off and a secret in reach, on triggers only writers start. */
function secretRows(content: string, file: string): SecurityCheckResult[] {
  const body = stripComments(content.replace(/\r\n/g, "\n"));
  const shared = secretsIn(body.slice(0, Math.max(0, body.search(/^jobs\s*:/m))));
  const jobs = new Map(parseJobs(body).map((j) => [j.id, j.body.split(/^\s*steps\s*:/m)[0]]));
  return parseSteps(body).flatMap((step) => {
    const reach = [...shared, ...secretsIn(jobs.get(step.job) ?? ""), ...secretsIn(stepText(step))];
    const names = [...new Set(reach)].join(", ");
    if (!names) return [];
    return approvalsOff(step).map((off) => ({
      category: "exposure" as const,
      name: `agent with approvals off can reach secrets: ${off.agent} ${off.flag}, job ${step.job} (${file})`,
      status: "warn" as const,
      severity: "medium" as const,
      detail:
        `${file}:${off.line}: job ${step.job} runs the ${off.agent} agent with approvals off ` +
        `(${off.flag}) and these secrets in its reach: ${names}. Text it reads in a dependency, a ` +
        "file or a web page can talk it into using them, and nobody is asked",
      suggestion: `${off.approvalsOn} Otherwise move the secrets to a job or step the agent does not run in`,
      rule: APPROVALS_RULE,
    }));
  });
}

/** Agent steps with approvals off where an outsider or a secret is in reach, or beside a stored token. */
export function auditAgentPosture(content: string, file: string): SecurityCheckResult[] {
  const on = workflowTriggers(content).filter((t) => OUTSIDER_TRIGGERS.includes(t));
  if (on.length === 0) return secretRows(content, file);
  const steps = parseSteps(content);
  const triggers = on.join(", ");
  return [...approvalRows(steps, triggers, file), ...tokenRows(steps, triggers, file)];
}
