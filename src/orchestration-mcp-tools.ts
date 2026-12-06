/**
 * MCP tools that start or steer another agent: a nested-agent launch that goes through no shell.
 *
 * T3 Code gives the agents it starts an MCP server whose tools launch more agents (`delegate_task`,
 * `t3_thread_launch`, `t3_thread_send`, …), and outside agents get the same tools over its `/mcp`
 * endpoint. A new thread runs at the project's default permission mode, Full access unless changed,
 * and a child "never exceeds its parent's mode", which is Full access by default (kit-research#241).
 * `gate-bash` refuses `t3 thread start` on the command line (src/nested-agent-bypass.ts), but these
 * calls are MCP tools, which no kit matcher selected. kit now wires `gate-bash` to the tool names
 * below as well (Claude Code and Codex both send an MCP call to PreToolUse as
 * `mcp__<server>__<tool>`), and refuses them the same way.
 *
 * Tool names and descriptions from pingdotgg/t3code 0.1.13, read as data
 * (`apps/server/src/mcp/toolkits/{orchestrator,project,thread,workflow,attachment}/tools.ts`):
 * - `delegate_task`: "Start one child agent".
 * - `t3_thread_launch`: starts a thread with a message, in the project or a new worktree.
 * - `t3_thread_send`: "starts an idle thread, steers a running turn, or queues";
 *   `t3_thread_send_attachments` sends the same message with files.
 * - `create_threads`: "Create new top-level threads".
 * - `schedule_task`: "scheduled work that runs with no turn active"; `run_scheduled_task_now`.
 * - `t3_workflow`: durable workflows. Only its `start`, `resume` and `signal` actions run or wake one,
 *   so the read and store actions pass; an action kit does not know is refused (fail-closed).
 *
 * The server name is the user's choice, so any server's tool of these names is refused.
 *
 * pogon (pogon.build) names its server itself, so its tool is refused by its full name only, and a
 * calendar-style `schedule` tool on another server is left alone (kit-research
 * `docs/research/pogon-vs-kit.md`, from pogonbuild/runner read as data):
 * - `mcp__pogon__schedule` (`apps/runner/src/schedule.ts`): "Pogon runs each schedule itself, after
 *   this session ends", optionally as a new task each time. Its `create` and `resume` actions set a
 *   run going; `list`, `pause` and `remove` do not, and pass. An unknown action is refused.
 *
 * Pure.
 */

/** The tools, and what calling one does. */
const LAUNCH_TOOLS: Record<string, string> = {
  delegate_task: "starts a child agent",
  t3_thread_launch: "starts an agent thread",
  t3_thread_send: "starts or steers an agent thread",
  t3_thread_send_attachments: "starts or steers an agent thread",
  create_threads: "creates agent threads",
  schedule_task: "schedules an agent run with nobody watching",
  run_scheduled_task_now: "runs a scheduled agent task",
  t3_workflow: "starts or wakes a durable agent workflow",
};

/** Tools refused only on one server, keyed `<server>__<tool>`: the server names itself. */
const SERVER_LAUNCH_TOOLS: Record<string, string> = {
  pogon__schedule: "schedules an agent run that pogon starts after this session ends",
};

/** `t3_workflow` actions that neither start nor wake a run. */
const WORKFLOW_PASSES = new Set([
  "list",
  "read",
  "questions",
  "hooks",
  "store",
  "store_set",
  "store_delete",
  "withdraw",
  "cancel",
]);

/** Per tool (a `LAUNCH_TOOLS` name or a `SERVER_LAUNCH_TOOLS` key), the actions that pass. */
const ACTION_PASSES: Record<string, ReadonlySet<string>> = {
  t3_workflow: WORKFLOW_PASSES,
  pogon__schedule: new Set(["list", "pause", "remove"]),
};

/**
 * The PreToolUse matcher for these tools. A regular expression in both harnesses: Claude Code reads
 * any matcher with other characters than letters, digits, `_`, `-`, `,`, `|` and spaces as one
 * (https://code.claude.com/docs/en/hooks, "Matcher patterns"); Codex matchers are regular expressions
 * (kit writes `^Bash$` there).
 */
export const ORCHESTRATION_MCP_MATCHER = `^mcp__(.+__(${Object.keys(LAUNCH_TOOLS).join("|")})|${Object.keys(SERVER_LAUNCH_TOOLS).join("|")})$`;

/**
 * The matchers kit wrote for these tools before, newest first. An installed group with one of them
 * is still kit's orchestration group, never a shell group. `kit agent-config` rewrites it to
 * `ORCHESTRATION_MCP_MATCHER` in Claude Code's settings. In a Codex config it leaves that block as
 * it is and adds the current one beside it: the matcher is part of a Codex hook's trusted hash, so
 * rewriting it would stop the hook until the person trusts it again.
 */
const PRIOR_ORCHESTRATION_MCP_MATCHERS = [
  "^mcp__.+__(delegate_task|t3_thread_launch|t3_thread_send|t3_thread_send_attachments|create_threads|schedule_task|run_scheduled_task_now|t3_workflow)$",
];

/** Is `matcher` kit's orchestration matcher, current or one it wrote before? */
export function isOrchestrationMatcher(matcher: string | undefined): boolean {
  return (
    matcher === ORCHESTRATION_MCP_MATCHER ||
    (matcher !== undefined && PRIOR_ORCHESTRATION_MCP_MATCHERS.includes(matcher))
  );
}

/** What was caught: the full tool name, what it does, and why nobody approves what it runs. */
export interface OrchestrationLaunch {
  tool: string;
  what: string;
  why: string;
}

const T3_WHY =
  "at a permission mode this session cannot see (T3 Code's default is Full access, approvals off)";
const POGON_WHY = "run by pogon later, under settings this session cannot see";

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

/** The `SERVER_LAUNCH_TOOLS` or `LAUNCH_TOOLS` key a tool name hits, or undefined. Pure. */
function launchKey(tool: string): string | undefined {
  const server = /^mcp__(.+)$/.exec(tool)?.[1];
  if (server !== undefined && Object.hasOwn(SERVER_LAUNCH_TOOLS, server)) return server;
  const name = /^mcp__.+__([A-Za-z0-9_-]+)$/.exec(tool)?.[1];
  return name !== undefined && Object.hasOwn(LAUNCH_TOOLS, name) ? name : undefined;
}

/** The orchestration launch in a PreToolUse payload (`tool_name`, `tool_input`), or null. Pure. */
export function orchestrationLaunch(payload: unknown): OrchestrationLaunch | null {
  const p = (payload ?? {}) as { tool_name?: unknown; tool_input?: unknown };
  const tool = str(p.tool_name) ?? "";
  const key = launchKey(tool);
  if (key === undefined) return null;
  const passes = ACTION_PASSES[key];
  const action = str((p.tool_input as { action?: unknown } | undefined)?.action);
  if (passes && action !== undefined && passes.has(action)) return null;
  const onServer = Object.hasOwn(SERVER_LAUNCH_TOOLS, key);
  const what = onServer ? SERVER_LAUNCH_TOOLS[key]! : LAUNCH_TOOLS[key]!;
  return { tool, what, why: onServer ? POGON_WHY : T3_WHY };
}

/** The refusal for `gate-bash`, or null. */
export function orchestrationRefusal(payload: unknown): string | null {
  const found = orchestrationLaunch(payload);
  if (!found) return null;
  return (
    `${found.tool} ${found.what}: a nested agent, started through an MCP tool, ${found.why}, so ` +
    "it would run commands nobody approves, outside this session's permission prompts. Ask the person to " +
    "start it. Running an agent unattended is the person's decision, not the agent's (fail-closed)"
  );
}
