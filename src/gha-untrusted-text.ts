/**
 * Text an outsider writes, expanded by `${{ }}` where a shell or an agent reads it as instructions.
 *
 * GitHub Actions replaces `${{ … }}` before the step runs, so an issue title in a `run:` script is
 * part of the command, and an issue body in an agent's `prompt:` (or in the `env:` the agent reads)
 * is part of the agent's instructions. CVE-2026-85259 (run-gemini-cli triage workflows, CVSS 4.0
 * 10.0) put an issue's title and body into the agent's prompt through `env:`; Shai-Hulud 2's
 * `discussion` backdoor echoed `github.event.discussion.body` in `run:` (kit-research
 * `gemini-cli-actions-cve-2026-85259-vs-kit` D1, `attack-detection-rules-catalog-vs-kit` Plan 4).
 *
 * Four places, each its own row with `file:line`:
 *   - `run:` of any step (the shell reads it);
 *   - the `script:` input of `actions/github-script`, which GitHub's toolkit runs as JavaScript with
 *     the job's token: the same injection as `run:`, in another language;
 *   - `env:` of an agent step (the agent reads it; for any other step `env:` is the safe way to pass
 *     such text, so it is not reported there);
 *   - any `with:` input of a known agent action (`prompt`, `direct_prompt`, `custom_instructions`, …).
 * The fields are in src/gha-agent-steps.ts. Not read: `with:` of other actions (other script
 * runners such as `amadevus/pwsh-script` are not listed yet), job- or workflow-level `env:`, local
 * composite actions (an `action.yml` under `.github/actions`), text that reaches `run:` through a step output
 * (`steps.x.outputs.y`), and bracket syntax (`github.event['issue']`) (kit-research
 * `github-actions-script-injection-post-vs-kit`). Pure.
 */
import type { SecurityCheckResult } from "./security-types.js";
import {
  agentAction,
  parseSteps,
  stepAgent,
  untrustedFields,
  type WorkflowStep,
} from "./gha-agent-steps.js";

const SHELL_RULE = {
  id: "CWE-78",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/78.html",
  title: "Improper Neutralization of Special Elements used in an OS Command",
};
const CODE_RULE = {
  id: "CWE-94",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/94.html",
  title: "Improper Control of Generation of Code ('Code Injection')",
};
const PROMPT_RULE = {
  id: "CWE-1427",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/1427.html",
  title: "Improper Neutralization of Input Used for LLM Prompting",
};

interface Hit {
  name: string;
  line: number;
  kind: "run" | "script" | "env" | "input";
  field: string;
  job: string;
  agent?: string;
}

function runHits(step: WorkflowStep, file: string): Hit[] {
  return step.run.flatMap((r) =>
    untrustedFields(r.text).map((field) => ({
      name: `untrusted text in run: ${field}, job ${step.job} (${file})`,
      line: r.line,
      kind: "run" as const,
      field,
      job: step.job,
    })),
  );
}

/** Actions whose input is code they run, by repository, with that input. */
const SCRIPT_ACTIONS: ReadonlyMap<string, string> = new Map([["actions/github-script", "script"]]);

function scriptHits(step: WorkflowStep, file: string): Hit[] {
  const repo = step.uses.split("@")[0].toLowerCase();
  const input = SCRIPT_ACTIONS.get(repo);
  if (!input) return [];
  return step.with
    .filter((w) => w.key === input)
    .flatMap((w) =>
      untrustedFields(w.value).map((field) => ({
        name: `untrusted text in script: ${field}, job ${step.job} (${file})`,
        line: w.line,
        kind: "script" as const,
        field,
        job: step.job,
      })),
    );
}

function agentHits(step: WorkflowStep, file: string): Hit[] {
  const agent = stepAgent(step);
  if (!agent) return [];
  const hits: Hit[] = [];
  for (const e of step.env) {
    for (const field of untrustedFields(e.value)) {
      const name = `untrusted text in agent env ${e.key}: ${field}, job ${step.job} (${file})`;
      hits.push({ name, line: e.line, kind: "env", field, job: step.job, agent });
    }
  }
  if (!agentAction(step.uses)) return hits;
  for (const w of step.with) {
    for (const field of untrustedFields(w.value)) {
      const name = `untrusted text in agent input ${w.key}: ${field}, job ${step.job} (${file})`;
      hits.push({ name, line: w.line, kind: "input", field, job: step.job, agent });
    }
  }
  return hits;
}

const WHO =
  "whoever can open an issue, comment, open a pull request or name a branch writes that text";

function detail(hit: Hit, file: string, more: number[]): string {
  const also = more.length ? ` (also line${more.length > 1 ? "s" : ""} ${more.join(", ")})` : "";
  const where = `${file}:${hit.line}${also}`;
  if (hit.kind === "run")
    return `${where}: \${{ ${hit.field} }} is pasted into the shell script before it runs, so ${WHO}, and with it part of the command`;
  if (hit.kind === "script")
    return `${where}: \${{ ${hit.field} }} is pasted into the actions/github-script JavaScript before it runs, so ${WHO}, and with it part of the code, which runs with the job's token`;
  const via = hit.kind === "env" ? "through the step's env" : "as an action input";
  return `${where}: \${{ ${hit.field} }} reaches the ${hit.agent} agent ${via}, so ${WHO} into the agent's instructions; an agent that can run commands or holds the job's secrets and token then acts for that person (CVE-2026-85259)`;
}

const SUGGEST_RUN =
  'pass the text through the step\'s env (`TITLE: ${{ github.event.issue.title }}`) and use it quoted (`"$TITLE"`), never inside `${{ }}` in the script';
const SUGGEST_SCRIPT =
  "pass the text through the step's env (`BODY: ${{ github.event.comment.body }}`) and read it as `process.env.BODY`, or read `context.payload` in the script; never put `${{ }}` of event text in `script:`";
const SUGGEST_AGENT =
  "give the agent the text as data, not as its prompt: write it to a file with jq and let the prompt name the file; keep the agent's approvals on and its shell tools off, and give the job no secrets or write token it does not need";

const SUGGEST = {
  run: SUGGEST_RUN,
  script: SUGGEST_SCRIPT,
  env: SUGGEST_AGENT,
  input: SUGGEST_AGENT,
};
const RULE = { run: SHELL_RULE, script: CODE_RULE, env: PROMPT_RULE, input: PROMPT_RULE };

/** One row per place, field and job that expands untrusted text; repeats are listed as lines. */
export function auditUntrustedText(content: string, file: string): SecurityCheckResult[] {
  const hits = parseSteps(content).flatMap((s) => [
    ...runHits(s, file),
    ...scriptHits(s, file),
    ...agentHits(s, file),
  ]);
  const byName = new Map<string, Hit[]>();
  for (const h of hits) byName.set(h.name, [...(byName.get(h.name) ?? []), h]);
  return [...byName.values()].map(([first, ...rest]) => ({
    category: "exposure" as const,
    name: first.name,
    status: "warn" as const,
    severity: "high" as const,
    detail: detail(
      first,
      file,
      rest.map((h) => h.line),
    ),
    suggestion: SUGGEST[first.kind],
    rule: RULE[first.kind],
  }));
}
