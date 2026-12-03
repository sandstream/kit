/**
 * The steps of a GitHub Actions workflow, and which of them run a coding agent.
 *
 * Shared by the rules on text an outsider writes (src/gha-untrusted-text.ts) and on agent steps
 * an outsider can start (src/gha-agent-posture.ts). CVE-2026-85259 (run-gemini-cli triage
 * workflows) chained an `issues` trigger, the issue's title and body in a step's `env:` and the
 * agent's prompt, and an agent that could run shell commands (kit-research
 * `gemini-cli-actions-cve-2026-85259-vs-kit`); the same shapes exist for Claude Code and Codex.
 *
 * An agent step is a `uses:` of a known agent action, or a `run:` command whose command word is an
 * agent CLI kit's gate knows (`nestedAgentCli`, read through the same shell carriers). No YAML
 * dependency (ADR-0002): this reads block-style steps line by line; flow-style steps
 * (`steps: [ … ]`, `with: { … }`) are not read. Pure.
 */
import { readThroughCarriers } from "./gate-bash-carriers.js";
import { nestedAgentCli } from "./nested-agent-bypass.js";

/**
 * Triggers a person without write access can start, whose run gets the repository's secrets: an
 * issue or comment (`issues`, `issue_comment`, `discussion`, `discussion_comment`), a fork's pull
 * request (`pull_request_target`), and a run that follows one (`workflow_run`).
 */
export const OUTSIDER_TRIGGERS: readonly string[] = [
  "issues",
  "issue_comment",
  "discussion",
  "discussion_comment",
  "pull_request_target",
  "workflow_run",
];

/**
 * Event fields whose text an outsider writes (GitHub's "untrusted input" list): issue, pull request,
 * comment, review and discussion text, branch names, commit messages and authors, wiki page names.
 */
const UNTRUSTED_FIELD = new RegExp(
  String.raw`\bgithub\.(?:head_ref|event\.(?:` +
    [
      String.raw`issue\.(?:title|body)`,
      String.raw`pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))`,
      String.raw`(?:comment|review|review_comment)\.body`,
      String.raw`discussion\.(?:title|body)`,
      String.raw`pages(?:\[[^\]]*\]|\.[\w*]+)\.page_name`,
      String.raw`(?:commits(?:\[[^\]]*\]|\.[\w*]+)|head_commit)\.(?:message|author\.(?:email|name))`,
      String.raw`workflow_run\.(?:head_branch|head_commit\.(?:message|author\.(?:email|name)))`,
    ].join("|") +
    String.raw`))\b`,
  "g",
);
/** The whole event, or a whole object that holds such text, turned into JSON. */
const UNTRUSTED_OBJECT =
  /\btoJSON\(\s*github\.event(?:\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|workflow_run))?\s*\)/gi;
const EXPRESSION = /\$\{\{([\s\S]*?)\}\}/g;

/** The untrusted fields `text` expands inside `${{ }}`, in order, each once. */
export function untrustedFields(text: string): string[] {
  const found: string[] = [];
  for (const [, expr] of text.matchAll(EXPRESSION)) {
    for (const m of expr.matchAll(UNTRUSTED_OBJECT)) found.push(m[0].replace(/\s+/g, ""));
    for (const m of expr.matchAll(UNTRUSTED_FIELD)) found.push(m[0]);
  }
  return [...new Set(found)];
}

/** Agent actions, by repository, with the agent they run. Inputs read from each action.yml. */
const AGENT_ACTIONS: ReadonlyMap<string, string> = new Map([
  ["google-github-actions/run-gemini-cli", "gemini"],
  ["google-gemini/gemini-cli-action", "gemini"],
  ["anthropics/claude-code-action", "claude"],
  ["anthropics/claude-code-base-action", "claude"],
  ["openai/codex-action", "codex"],
]);

/** One `key: value` under a step's `with:` or `env:`, with its 1-based line. */
export interface StepInput {
  key: string;
  line: number;
  /** The value, its continuation lines joined with newlines. */
  value: string;
}

export interface WorkflowStep {
  job: string;
  /** 1-based line of the step's `-`. */
  line: number;
  /** The `uses:` value without its quotes, or "". */
  uses: string;
  /** The `run:` script, line by line, with 1-based lines. */
  run: { line: number; text: string }[];
  with: StepInput[];
  env: StepInput[];
}

const indentOf = (line: string): number => line.length - line.trimStart().length;
const isContent = (line: string): boolean => line.trim() !== "" && !line.trim().startsWith("#");
const stripComment = (line: string): string => line.replace(/(^|\s)#.*$/, "");
const unquote = (s: string): string => s.trim().replace(/^(['"])(.*)\1$/, "$2");
const BLOCK = /^[|>][-+0-9]*$/;
const KEY = /^([A-Za-z0-9_.-]+)\s*:(?:\s+(.*))?$/;

/** The index after the last line nested deeper than `indent`, from `from`. */
function blockEnd(lines: string[], from: number, indent: number): number {
  let n = from;
  while (n < lines.length && !(isContent(lines[n]) && indentOf(lines[n]) <= indent)) n++;
  return n;
}

/** The keys of a mapping nested under the key at `at`, each with its value and line. */
function mapping(lines: string[], at: number, end: number, base: number): StepInput[] {
  const out: StepInput[] = [];
  const first = lines.slice(at + 1, end).find(isContent);
  if (!first) return out;
  const indent = indentOf(first);
  for (let n = at + 1; n < end; n++) {
    if (!isContent(lines[n]) || indentOf(lines[n]) !== indent) continue;
    const m = KEY.exec(stripComment(lines[n]).trim());
    if (!m) continue;
    const stop = blockEnd(lines, n + 1, indent);
    const inline = (m[2] ?? "").trim();
    const more = lines.slice(n + 1, Math.min(stop, end)).map((l) => l.trim());
    const value = BLOCK.test(inline) ? more.join("\n") : [unquote(inline), ...more].join("\n");
    out.push({ key: m[1], line: base + n + 1, value: value.trim() });
  }
  return out;
}

/** The `run:` key at `at`, line by line: its inline value or its block scalar's lines. */
function runScript(lines: string[], at: number, end: number, base: number, inline: string) {
  if (inline !== "" && !BLOCK.test(inline))
    return [{ line: base + at + 1, text: unquote(stripComment(inline)) }];
  return lines
    .slice(at + 1, end)
    .map((text, i) => ({ line: base + at + i + 2, text: text.trim() }))
    .filter((r) => r.text !== "");
}

/** One step from its lines (the first holds the `-`), `base` its 0-based offset in the file. */
function readStep(job: string, raw: string[], base: number): WorkflowStep {
  const lines = [raw[0].replace(/-/, " "), ...raw.slice(1)];
  const keyIndent = indentOf(lines[0].trim() === "" ? (lines.find(isContent) ?? "") : lines[0]);
  const step: WorkflowStep = { job, line: base + 1, uses: "", run: [], with: [], env: [] };
  for (let n = 0; n < lines.length; n++) {
    if (!isContent(lines[n]) || indentOf(lines[n]) !== keyIndent) continue;
    const m = KEY.exec(stripComment(lines[n]).trim());
    if (!m) continue;
    const end = blockEnd(lines, n + 1, keyIndent);
    const inline = (m[2] ?? "").trim();
    if (m[1] === "uses") step.uses = unquote(stripComment(inline));
    else if (m[1] === "run") step.run = runScript(lines, n, end, base, inline);
    else if (m[1] === "with" || m[1] === "env") step[m[1]] = mapping(lines, n, end, base);
  }
  return step;
}

/** The steps under one `steps:` key at line index `at`. */
function stepsAt(lines: string[], at: number, job: string): WorkflowStep[] {
  const end = blockEnd(lines, at + 1, indentOf(lines[at]));
  const first = lines.slice(at + 1, end).find(isContent);
  if (!first || !first.trimStart().startsWith("-")) return [];
  const dash = indentOf(first);
  const starts: number[] = [];
  for (let n = at + 1; n < end; n++) {
    if (indentOf(lines[n]) === dash && /^-(\s|$)/.test(lines[n].trimStart())) starts.push(n);
  }
  return starts.map((s, i) => readStep(job, lines.slice(s, starts[i + 1] ?? end), s));
}

/** Every block-style step in the workflow, with the job it belongs to. */
export function parseSteps(content: string): WorkflowStep[] {
  const lines = content.split(/\r?\n/);
  const jobsAt = lines.findIndex((l) => /^jobs\s*:\s*(#.*)?$/.test(l));
  if (jobsAt < 0) return [];
  const end = blockEnd(lines, jobsAt + 1, 0);
  const jobIndent = indentOf(lines.slice(jobsAt + 1, end).find(isContent) ?? "");
  const out: WorkflowStep[] = [];
  let job = "";
  for (let n = jobsAt + 1; n < end; n++) {
    const header = /^\s*([A-Za-z0-9_-]+)\s*:\s*$/.exec(stripComment(lines[n]));
    if (header && indentOf(lines[n]) === jobIndent) job = header[1];
    else if (/^steps\s*:\s*$/.test(stripComment(lines[n]).trim())) {
      out.push(...stepsAt(lines, n, job));
      n = blockEnd(lines, n + 1, indentOf(lines[n])) - 1; // a step's text is not another key
    }
  }
  return out;
}

/** The agent action a `uses:` value names (`anthropics/claude-code-action@v1` → claude), or null. */
export function agentAction(uses: string): string | null {
  const repo = uses.split("@")[0].toLowerCase().split("/").slice(0, 2).join("/");
  return AGENT_ACTIONS.get(repo) ?? null;
}

/** The run script's commands, `\` continuations joined, each with the line it starts on. */
export function runCommands(step: WorkflowStep): { line: number; text: string }[] {
  const out: { line: number; text: string }[] = [];
  let open = false;
  for (const r of step.run) {
    const last = out.at(-1);
    if (open && last) last.text = `${last.text.replace(/\\$/, "")} ${r.text}`;
    else out.push({ ...r });
    open = r.text.endsWith("\\");
  }
  return out;
}

const AGENT_READER = {
  isTarget: (word: string) => nestedAgentCli(word) !== null,
  read: (head: string) => nestedAgentCli(head),
};

/** The agent a run command starts (`npx @google/gemini-cli …` → gemini), or null. */
export function runAgent(command: string): string | null {
  return readThroughCarriers(command, AGENT_READER);
}

/** The agent this step runs, by its action or by a command in its script, or null. */
export function stepAgent(step: WorkflowStep): string | null {
  return (
    agentAction(step.uses) ??
    runCommands(step)
      .map((c) => runAgent(c.text))
      .find(Boolean) ??
    null
  );
}
