/**
 * The shell commands an MCP call carries, so that `kit gate-mcp` can judge them as `gate-bash` does.
 *
 * `gate-bash` reads the shell tool. An MCP server that runs commands is another way to the same
 * shell: `git push --force` as an argument of a `start_process` tool, or typed into another terminal
 * through Agentic Crafting Table's `workspace_run`, passed (kit-research
 * `agentic-crafting-table-vs-kit`). That app's agents can also merge a pull request and approve a
 * deployment through the same tool; those are the person's decision, as with `gh pr merge`.
 *
 * Read as a command, at any depth of the arguments:
 *   - the text under `command`, `cmd`, `command_line`, `shell_command` or `commands` (capitals, `_`
 *     and `-` do not count), with an `args` list beside it, or the list itself as one command;
 *   - what Agentic Crafting Table types into a terminal (`terminal.input`), line by line, and the
 *     check of a goal (`goal_set`), which it runs outside the agent's permissions.
 *
 * Not covered: a command under another name (`script`, `code`, `input`), one typed a few characters
 * per call, SQL, and what the server does by itself. Pure.
 */
type Fields = Record<string, unknown>;

const fold = (name: string): string => name.replace(/[^A-Za-z0-9]/g, "").toLowerCase();
const isFields = (v: unknown): v is Fields =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const isText = (v: unknown): v is string => typeof v === "string" && v.trim() !== "";

const COMMAND_KEYS = new Set(["command", "cmd", "commandline", "shellcommand"]);
const ARGUMENT_KEYS = new Set(["args", "arguments", "argv"]);

/** One word as a shell would need it written, so an argument list reads back as the same words. */
const quoted = (word: string): string =>
  /^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`;

/** A list of plain words as one command line, or null when it holds anything else. */
function wordsAsCommand(list: unknown): string | null {
  if (!Array.isArray(list) || list.length === 0) return null;
  const plain = list.every((w) => typeof w === "string" || typeof w === "number");
  return plain ? list.map((w) => quoted(String(w))).join(" ") : null;
}

function commandsOf(fields: Fields): string[] {
  const entries = Object.entries(fields).map(([key, value]) => [fold(key), value] as const);
  const rest = wordsAsCommand(entries.find(([key]) => ARGUMENT_KEYS.has(key))?.[1]);
  return entries.flatMap(([key, value]) => {
    if (key === "commands" && Array.isArray(value)) return value.filter(isText);
    if (!COMMAND_KEYS.has(key) && key !== "commands") return [];
    if (isText(value)) return [rest ? `${value} ${rest}` : value];
    return wordsAsCommand(value) ?? [];
  });
}

/** The arguments as objects. Codex sends arguments it could not parse as text. */
function parsed(input: unknown): unknown {
  if (typeof input !== "string") return input;
  try {
    return JSON.parse(input);
  } catch {
    return null; // not an object: there is no named argument to read
  }
}

/** Agentic Crafting Table's own calls: typed text and a goal's check. */
function tableCommands(tool: string, input: Fields): string[] {
  if (tool === "goalset") return [wordsAsCommand(input.check) ?? ""].filter(Boolean);
  if (tool !== "workspacerun" || input.action !== "terminal.input") return [];
  const data = isFields(input.arguments) ? input.arguments.data : undefined;
  return typeof data === "string" ? data.split(/[\r\n]+/).filter(isText) : [];
}

const toolOf = (name: string): string => fold(name.slice(name.lastIndexOf("__") + 2));

/** Every shell command in this MCP call, in order. Iterative: a deep value cannot overflow. */
export function mcpCallCommands(toolName: string, toolInput: unknown): string[] {
  const input = parsed(toolInput);
  const out = isFields(input) ? tableCommands(toolOf(toolName), input) : [];
  const todo: unknown[] = [input];
  while (todo.length > 0) {
    const value = todo.pop();
    if (isFields(value)) out.push(...commandsOf(value));
    if (isFields(value) || Array.isArray(value)) todo.push(...Object.values(value).reverse());
  }
  return out;
}

const PERSON_ACTIONS = new Map([
  ["pr.merge", "merges a pull request, or arms its auto-merge"],
  ["rollout.approve", "approves a deployment"],
]);

/** What Agentic Crafting Table would do for the person in this call, or null. */
export function tableDecision(toolName: string, toolInput: unknown): string | null {
  const input = parsed(toolInput);
  if (toolOf(toolName) !== "workspacerun" || !isFields(input)) return null;
  const args = isFields(input.arguments) ? input.arguments : {};
  if (input.action === "resource.action") return PERSON_ACTIONS.get(String(args.actionId)) ?? null;
  return input.action === "github.rollout.autoDeploy" && args.operation === "set"
    ? "arms an automatic merge and deployment"
    : null;
}
