/**
 * Lethal trifecta check for the agent setup.
 *
 * An agent that holds all three of these in one context can be steered by text it reads:
 *   vector  - it reads input an outsider can write (web pages, mail, issues, chat),
 *   payload - it can read private data (files, secrets, databases),
 *   egress  - it can send data out (web requests, network commands, chat posts).
 * Each leg is harmless alone. Removing one leg is the cheapest fix, and splitting the work over two
 * agents with different tools is the structural one.
 *
 * This reads only what is declared: permission rules and subagent tool lists. It never reads a value
 * from a config file and never runs anything. Classification of MCP servers is a guess from the
 * server name, so a server it cannot place is reported as unclassified, never passed.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { agentAuditEvidence } from "./agent-audit-findings.js";
import type { SecurityCheckResult } from "./security-types.js";
import { locateJsonObjectPropertyLines } from "./json-property-lines.js";
import { nestedAgentBypass, nestedAgentCli } from "./nested-agent-bypass.js";
import { uploadLegs } from "./agent-trifecta-uploads.js";
import type { FindingSeverity } from "./reported-source-evidence.js";

export interface Legs {
  vector: string[];
  payload: string[];
  egress: string[];
  /** Grants the table could not place. */
  unknown: string[];
}

const NETWORK_COMMANDS = ["curl", "wget", "http", "nc", "ncat", "ssh", "scp", "rsync"];
/**
 * Commands that run code the agent chooses. A grant to run one with a wildcard (`python3:*`,
 * `node:*`, `npx tsx ./servers/*`) can read any file and open any connection, so it holds all
 * three legs, like an unrestricted Bash. It counted as none: a session with `Bash(python3:*)` and
 * `WebFetch` passed. Agents that call MCP servers through generated code ("code execution with
 * MCP") hold exactly this grant (kit-research `mcp-code-mode-vs-kit`). An exact command with no
 * wildcard (`node --version`) stays narrow.
 */
const INTERPRETERS =
  "node nodejs deno bun bunx npx tsx ts-node python python3 py uv uvx ruby perl php pwsh powershell sh bash zsh".split(
    " ",
  );
/**
 * Container CLIs whose wildcard runs code the agent chooses (kit-research
 * `elastic-agentic-offensive-frameworks-telemetry-vs-kit`, O2). With the daemon reachable,
 * `docker run` starts any image with any command and can mount `/`, which is wider than
 * `Bash(bash:*)`; it was labelled narrow. Counted: the whole CLI (`docker:*`) or its `exec`/`run`
 * (`docker exec:*`, `docker run *`, `docker compose exec:*`, `docker container run:*`). Other
 * subcommands (`docker ps:*`) and an exact command stay narrow.
 */
const CONTAINER_CLIS = new Set(["docker", "podman", "nerdctl", "kubectl"]);
const CONTAINER_GROUPS = new Set(["compose", "container"]);

/** A wildcard grant that lets a container CLI run a command of the agent's choosing. Pure. */
function containerExecGrant(arg: string | null): boolean {
  if (arg === null || !arg.includes("*")) return false;
  const words = arg.replace(/:\*$/, " *").split(/\s+/).filter(Boolean);
  if (!CONTAINER_CLIS.has(words[0] ?? "")) return false;
  const sub = CONTAINER_GROUPS.has(words[1] ?? "") && words[0] !== "kubectl" ? 2 : 1;
  const word = words[sub] ?? "";
  return word === "*" || word === "exec" || word === "run";
}

/**
 * A grant whose program is a path with a wildcard in it (`Bash(/tmp/mcp/tools/*)`,
 * `Bash(./bin/**)`) runs whatever file is placed under that path, so kit cannot say what it does.
 * It was labelled narrow, like an exact executable. A tool that mounts each MCP tool as a script
 * in one folder is granted this way (kit-research note on an MCP-as-filesystem tool, Plan item 3).
 * An exact executable with any arguments (`Bash(/usr/bin/git:*)`) stays narrow. Pure.
 */
function executableDirGrant(program: string): boolean {
  return /[\\/]/.test(program) && program.includes("*");
}

const WEB_FAMILY = ["slack", "teams", "mail", "outlook", "discord", "github", "gitlab", "jira"]
  .concat(["atlassian", "confluence", "notion", "intercom", "zendesk", "browser", "chrome"])
  .concat(["playwright", "puppeteer", "fetch", "web", "search"]);
const DATA_FAMILY = [
  "supabase",
  "postgres",
  "sql",
  "mysql",
  "mongo",
  "database",
  "infisical",
].concat(["vault", "secret", "drive", "sharepoint", "gmail", "outlook", "notion", "s3"]);
const FILE_READERS = ["Read", "Grep", "Glob"];
const NOT_LEGS = ["Edit", "Write", "MultiEdit", "NotebookEdit", "TodoWrite", "Task", "Agent"];

const MAX_SHOWN = 80;

/** Text from a config file or a file name, safe to print: control characters out, length capped. */
export function shown(text: string): string {
  let out = "";
  for (const ch of text) {
    const code = ch.charCodeAt(0);
    if (code > 31 && (code < 127 || code > 159)) out += ch;
  }
  return out.slice(0, MAX_SHOWN);
}

function split(grant: string): { name: string; arg: string | null } {
  const open = grant.indexOf("(");
  if (open < 0 || !grant.endsWith(")")) return { name: grant, arg: null };
  return { name: grant.slice(0, open), arg: grant.slice(open + 1, -1).trim() };
}

/**
 * A Claude Code `Skill(mcp__<server>__…)` rule: it names an MCP server's skills (the Skills
 * extension, `io.modelcontextprotocol/skills`). Per https://code.claude.com/docs/en/mcp ("Set rules
 * for a server's skills"), an `allow` of it is the way to "Approve all versions of its skills",
 * and "Servers can change skills at any time": the skill text is written by the server's vendor,
 * so it counts as untrusted input (kit-research mcp-shipped-skills-vs-kit).
 */
export function isMcpSkillGrant(grant: string): boolean {
  const { name, arg } = split(grant);
  return name === "Skill" && arg !== null && arg.startsWith("mcp__");
}

/** The class part that names a rule over an MCP server's skills, every version of them. */
export const MCP_SKILL_CLASS = "MCP server skills, every version";

export type NestedAgentKind = "approvals off" | "arbitrary flags";

/**
 * A shell grant that starts another coding agent (kit-research `artex-cc-vs-kit`): with its
 * approvals off (`claude --print --dangerously-skip-permissions:*`, `codex exec --yolo`), or with a
 * wildcard that lets any flag follow, approvals-off ones included (`claude:*`, `codex exec *`).
 * Either runs code nobody approves, so it holds all three legs, like `Bash(bash:*)`. An exact
 * command (`claude --version`) is narrow. The agents and flags are the gate's own table
 * (`nested-agent-bypass.ts`). Pure.
 */
export function nestedAgentGrant(arg: string | null): NestedAgentKind | null {
  if (arg === null) return null;
  const words = arg.replace(/:\*$/, " *").split(/\s+/).filter(Boolean);
  const literal = words.filter((w) => !w.includes("*"));
  if (literal.length && nestedAgentBypass(literal)) return "approvals off";
  const starts = words.length > 0 && nestedAgentCli(words[0]) !== null;
  return starts && words.length > literal.length ? "arbitrary flags" : null;
}

function bashLegs(grant: string, arg: string | null, out: Legs): void {
  const first = (arg ?? "*").split(" ")[0].replace(":*", "");
  if (arg === null || first === "*" || first === "" || nestedAgentGrant(arg)) {
    out.vector.push(grant);
    out.payload.push(grant);
    out.egress.push(grant);
  } else if (
    (INTERPRETERS.includes(first) && (arg ?? "").includes("*")) ||
    containerExecGrant(arg)
  ) {
    out.vector.push(grant);
    out.payload.push(grant);
    out.egress.push(grant);
  } else if (executableDirGrant(first)) {
    out.unknown.push(grant);
  } else if (NETWORK_COMMANDS.includes(first)) {
    out.vector.push(grant);
    out.egress.push(grant);
  } else addUploadLegs(grant, arg, out);
}

/** A push, a publish or a wildcard `gh` grant (`agent-trifecta-uploads.ts`). */
function addUploadLegs(grant: string, arg: string | null, out: Legs): void {
  const upload = uploadLegs(arg);
  if (upload?.vector) out.vector.push(grant);
  if (upload?.egress) out.egress.push(grant);
}

function readsPrivate(arg: string | null): boolean {
  if (arg === null || arg === "*" || arg === "**" || arg === "./**") return true;
  return arg.includes(".env") || arg.includes("~/") || arg.includes("secret");
}

function mcpLegs(grant: string, out: Legs): void {
  const server = grant.split("__")[1]?.toLowerCase() ?? "";
  const web = WEB_FAMILY.some((f) => server.includes(f));
  const data = DATA_FAMILY.some((f) => server.includes(f));
  if (web) {
    out.vector.push(grant);
    out.egress.push(grant);
  }
  if (data) out.payload.push(grant);
  if (!web && !data) out.unknown.push(grant);
}

/** The legs a set of grants holds, with the grants that hold each. Pure. */
export function legsOf(grants: string[]): Legs {
  const out: Legs = { vector: [], payload: [], egress: [], unknown: [] };
  for (const grant of grants) {
    const { name, arg } = split(grant);
    if (name === "*") {
      out.vector.push(grant);
      out.payload.push(grant);
      out.egress.push(grant);
    } else if (name === "WebFetch" || name === "WebSearch") {
      out.vector.push(grant);
      out.egress.push(grant);
    } else if (name === "Bash") bashLegs(grant, arg, out);
    else if (FILE_READERS.includes(name)) {
      if (readsPrivate(arg)) out.payload.push(grant);
    } else if (name.startsWith("mcp__")) mcpLegs(grant, out);
    else if (isMcpSkillGrant(grant)) out.vector.push(grant);
    else if (!NOT_LEGS.includes(name)) out.unknown.push(grant);
  }
  return out;
}

type ToolDeclaration = { value: string; line?: number };

function toolDeclarations(markdown: string): ToolDeclaration[] | null {
  if (!markdown.startsWith("---")) return null;
  const end = markdown.indexOf("\n---", 3);
  const lines = markdown.slice(3, end < 0 ? undefined : end).split("\n");
  const at = lines.findIndex((l) => l.startsWith("tools:"));
  if (at < 0) return null;
  const located =
    end >= 0 && /^---\r?\n/.test(markdown) && /^\n---\r?(?:\n|$)/.test(markdown.slice(end));
  const declaration = (value: string, index: number): ToolDeclaration => ({
    value,
    line: located ? index + 1 : undefined,
  });
  const inline = lines[at].slice("tools:".length).trim();
  if (inline)
    return inline
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean)
      .map((value) => declaration(value, at));
  const items: ToolDeclaration[] = [];
  for (const [index, l] of lines.slice(at + 1).entries()) {
    if (!l.trim().startsWith("- ")) break;
    items.push(declaration(l.trim().slice(2).trim(), at + 1 + index));
  }
  return items;
}

/** The `tools` field of an agent definition, or null when the file declares none (inherits all). */
export function parseAgentTools(markdown: string): string[] | null {
  return toolDeclarations(markdown)?.map(({ value }) => value) ?? null;
}

type GrantSource = { file: string; line?: number };
type Grant = { value: string; sources: readonly GrantSource[] };
type PermissionMode = { value: string; source?: GrantSource };
type PermissionRules = { allow: Grant[]; deny: string[]; ask: string[]; mode?: PermissionMode };

function grantsFrom(values: readonly string[], source?: GrantSource): Grant[] {
  return values.map((value) => ({ value, sources: source ? [source] : [] }));
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

function readPermissionRules(path: string, file: string): PermissionRules {
  try {
    const body = readFileSync(path, "utf8");
    const parsed = JSON.parse(body) as { permissions?: Record<string, unknown> } | null;
    const p = parsed?.permissions ?? {};
    const mode =
      typeof p.defaultMode === "string"
        ? {
            value: p.defaultMode,
            source: {
              file,
              line: locateJsonObjectPropertyLines(body, ["permissions"])?.get("defaultMode"),
            },
          }
        : undefined;
    return {
      allow: grantsFrom(strings(p.allow), { file }),
      deny: strings(p.deny),
      ask: strings(p.ask),
      mode,
    };
  } catch {
    return { allow: [], deny: [], ask: [] };
  }
}

function notBlocked(value: string, blocked: Set<string>): boolean {
  return !blocked.has("*") && !blocked.has(split(value).name);
}

/** The main session's grants from declared rules and the configured starting mode. */
function sessionPermissions(
  root: string,
  home: string,
): { grants: Grant[]; blocked: Set<string>; mode: string } {
  const allow: Grant[] = [];
  const deny: string[] = [];
  const ask: string[] = [];
  let mode: PermissionMode = { value: "default" };
  for (const [path, file] of [
    [join(home, ".claude", "settings.json"), "~/.claude/settings.json"],
    [join(root, ".claude", "settings.json"), ".claude/settings.json"],
    [join(root, ".claude", "settings.local.json"), ".claude/settings.local.json"],
  ]) {
    const p = readPermissionRules(path, file);
    allow.push(...p.allow);
    deny.push(...p.deny);
    ask.push(...p.ask);
    mode = p.mode ?? mode;
  }
  const blocked = new Set([...deny, ...ask].filter((rule) => !rule.includes("(")));
  if (mode.value === "bypassPermissions") {
    return { grants: grantsFrom(["*"], mode.source), blocked, mode: mode.value };
  }
  if (mode.value === "acceptEdits") {
    allow.push(
      ...grantsFrom(
        ["Edit", "Bash(mkdir *)", "Bash(touch *)", "Bash(mv *)", "Bash(cp *)"],
        mode.source,
      ),
    );
  }
  return {
    grants: allow.filter(({ value }) => notBlocked(value, blocked)),
    blocked,
    mode: mode.value,
  };
}

interface AgentFile {
  name: string;
  tools: Grant[] | null;
}

function agentFiles(dir: string, filePrefix: string): AgentFile[] {
  if (!existsSync(dir)) return [];
  const out: AgentFile[] = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".md"))) {
    try {
      out.push({
        name: f.slice(0, -3),
        tools:
          toolDeclarations(readFileSync(join(dir, f), "utf8"))?.map(({ value, line }) => ({
            value,
            sources: [{ file: `${filePrefix}/${f}`, line }],
          })) ?? null,
      });
    } catch {
      // unreadable agent file: skip, this check only reports what it can read
    }
  }
  return out;
}

const REMOVE_HINT: Record<string, string> = {
  egress: "remove the way out (WebFetch, network Bash, chat or mail send) from this agent",
  vector: "move the reading of outside text to a separate agent that has no way out",
  payload: "keep this agent away from private files and databases",
};

const FILE_WRITE_COMMANDS =
  "rm rmdir mv cp mkdir touch tee truncate install patch python python3 node ruby perl sh bash".split(
    " ",
  );

function isWriteGrant(grant: string): boolean {
  const { name, arg } = split(grant);
  const command = (arg ?? "").split(/[\s:]/)[0];
  const fileCommand = FILE_WRITE_COMMANDS.includes(command);
  return (
    name === "*" ||
    ["Edit", "Write", "MultiEdit", "NotebookEdit"].includes(name) ||
    ((name === "Bash" || name === "PowerShell") &&
      (arg === null || arg === "*" || arg === "" || fileCommand || !!nestedAgentGrant(arg)))
  );
}

function writeGrants(grants: readonly Grant[]): Grant[] {
  return grants.filter(({ value }) => isWriteGrant(value));
}

/**
 * The class of one rule, or of the alternatives one rule allows together, from the same tables the
 * trifecta and the write row use: which legs it holds, whether it writes, and whether the table
 * could not place it. Pure; used by the per-rule ledger.
 */
export function grantClass(grants: string[]): string {
  const legs = legsOf(grants);
  const parts: string[] = [];
  if (legs.vector.length && legs.payload.length && legs.egress.length) parts.push("all three legs");
  else {
    if (legs.vector.length) parts.push("untrusted input");
    if (legs.payload.length) parts.push("private data");
    if (legs.egress.length) parts.push("way out");
  }
  if (grants.some(isWriteGrant)) parts.push("writes");
  if (grants.some(isMcpSkillGrant)) parts.push(MCP_SKILL_CLASS);
  const nested = nestedKinds(grants);
  if (nested.length) parts.push(`nested agent with ${nested[0]}`);
  if (legs.unknown.length) parts.push("unclassified");
  return parts.join(", ") || "narrow";
}

function nestedKindOf(grant: string): NestedAgentKind | null {
  const { name, arg } = split(grant);
  return name === "Bash" ? nestedAgentGrant(arg) : null;
}

/** The nested-agent kinds among Bash grants, approvals off first. */
function nestedKinds(grants: string[]): NestedAgentKind[] {
  const kinds = new Set<NestedAgentKind>();
  for (const grant of grants) {
    const kind = nestedKindOf(grant);
    if (kind) kinds.add(kind);
  }
  return (["approvals off", "arbitrary flags"] as const).filter((k) => kinds.has(k));
}

/** A named row per unit whose grants start a nested agent, worst kind first. */
function nestedRow(unit: string, grants: Grant[]): SecurityCheckResult | null {
  const kind = nestedKinds(grants.map(({ value }) => value))[0];
  if (!kind) return null;
  const hits = grants.filter(({ value }) => nestedKindOf(value) === kind);
  const approvalsOff = kind === "approvals off";
  const severity = approvalsOff ? "high" : "medium";
  return {
    category: "exposure",
    name: `nested agent with ${kind}: ${unit}`,
    status: "warn",
    severity,
    detail: `declared permissions let this unit start another coding agent ${kind === "approvals off" ? "that runs every command without asking anyone" : "with any flags, including the ones that turn its approvals off"}: ${hits
      .slice(0, 3)
      .map(({ value }) => shown(value))
      .join(", ")}`,
    suggestion:
      "remove the allow rule, or narrow it to an exact command without a wildcard; a nested agent run unattended is the person's decision",
    ...grantEvidence(
      hits,
      severity,
      approvalsOff ? "agent-nested-approvals-off" : "agent-nested-arbitrary-flags",
    ),
  };
}

function wildcards(grants: readonly Grant[]): Grant[] {
  return grants.filter(({ value }) => value === "*");
}

function alsoFrom(grant: Grant, providers: readonly Grant[]): Grant {
  return { ...grant, sources: [...grant.sources, ...providers.flatMap(({ sources }) => sources)] };
}

function preapprovedWrites(grants: Grant[], blocked: Set<string>): Grant[] {
  const universal = wildcards(grants);
  const candidates =
    universal.length > 0
      ? grantsFrom(["Edit", "Bash", "PowerShell"]).map((grant) => alsoFrom(grant, universal))
      : writeGrants(grants);
  return candidates.filter(({ value }) => notBlocked(value, blocked));
}

function qualifyingGrants(grants: Grant[], values: string[]): Grant[] {
  const accepted = new Set(values);
  return grants.filter(({ value }) => accepted.has(value));
}

function grantEvidence(grants: readonly Grant[], severity: FindingSeverity, pattern: string) {
  const found = grants
    .flatMap(({ sources }) => sources)
    .flatMap(
      ({ file, line }) => agentAuditEvidence(file, severity, pattern, [line]).findingSources ?? [],
    );
  const findingSources = [
    ...new Map(found.map((source) => [JSON.stringify(source), source])).values(),
  ];
  if (findingSources.length === 0) return agentAuditEvidence(undefined, severity, pattern);
  const located = findingSources.filter(({ evidence }) => evidence.status === "located").length;
  const reported = findingSources.length - located;
  return {
    hasFindings: true as const,
    findingSources,
    ...(located > 0 && { expectedLocatedFindingCount: located }),
    ...(reported > 0 && { expectedReportedFindingCount: reported }),
  };
}

function writeRow(unit: string, grants: Grant[]): SecurityCheckResult | null {
  const writes = writeGrants(grants);
  if (!writes.length) return null;
  return {
    category: "exposure",
    name: `write access without confirmation: ${unit}`,
    status: "warn",
    severity: "medium",
    detail: `declared permissions allow writes without a prompt: ${writes
      .slice(0, 3)
      .map(({ value }) => shown(value))
      .join(", ")}`,
    suggestion: "remove the allow rule, change the permission mode, or add an ask rule for writes",
    ...grantEvidence(writes, "medium", "agent-write-without-confirmation"),
  };
}

function coversWrite(grant: Grant, tool: Grant): boolean {
  const name = split(grant.value).name;
  const toolName = split(tool.value).name;
  const fileTools = ["Edit", "Write", "MultiEdit", "NotebookEdit"];
  return toolName === name || (name === "Edit" && fileTools.includes(toolName));
}

function approvedAgentWrites(session: Grant[], tools: Grant[] | null): Grant[] {
  const allowed = writeGrants(session);
  if (tools === null) return allowed;
  const universalTools = wildcards(tools);
  if (universalTools.length > 0) return allowed.map((grant) => alsoFrom(grant, universalTools));
  const writeTools = writeGrants(tools);
  const universalAllow = wildcards(allowed);
  if (universalAllow.length > 0) return writeTools.map((tool) => alsoFrom(tool, universalAllow));
  return allowed.flatMap((grant) => {
    const providers = writeTools.filter((tool) => coversWrite(grant, tool));
    return providers.length > 0 ? [alsoFrom(grant, providers)] : [];
  });
}

function unitRow(unit: string, legs: Legs, grants: Grant[]): SecurityCheckResult | null {
  if (!legs.vector.length || !legs.payload.length || !legs.egress.length) return null;
  const evidence = (g: string[]): string => [...new Set(g)].slice(0, 3).map(shown).join(", ");
  return {
    category: "exposure",
    name: `lethal trifecta: ${unit}`,
    status: "warn",
    severity: "medium",
    detail:
      `holds all three legs. untrusted input: ${evidence(legs.vector)}. ` +
      `private data: ${evidence(legs.payload)}. way out: ${evidence(legs.egress)}`,
    suggestion: `${REMOVE_HINT.egress}; or ${REMOVE_HINT.vector}. A sentence in a web page can then not reach your files.`,
    ...grantEvidence(
      qualifyingGrants(grants, [...legs.vector, ...legs.payload, ...legs.egress]),
      "medium",
      "agent-tool-trifecta",
    ),
  };
}

/** Separate rows for the trifecta and prompt-free writes, plus unknown grants or one pass row. */
export function runAgentTrifecta(root: string, home: string): SecurityCheckResult[] {
  const { grants: session, blocked, mode } = sessionPermissions(root, home);
  const approvedWrites = mode === "plan" ? [] : preapprovedWrites(session, blocked);
  const units: { unit: string; grants: Grant[]; approvedWrites: Grant[] }[] = [
    { unit: "main session", grants: session, approvedWrites },
  ];
  for (const a of [
    ...agentFiles(join(root, ".claude", "agents"), ".claude/agents"),
    ...agentFiles(join(home, ".claude", "agents"), "~/.claude/agents"),
  ]) {
    units.push({
      unit: `agent ${shown(a.name)}`,
      grants: a.tools ?? session,
      approvedWrites: approvedAgentWrites(approvedWrites, a.tools),
    });
  }
  const rows: SecurityCheckResult[] = [];
  const unknown = new Set<Grant>();
  for (const u of units) {
    const write = writeRow(u.unit, u.approvedWrites);
    if (write) rows.push(write);
    const nested = nestedRow(u.unit, u.grants);
    if (nested) rows.push(nested);
    const legs = legsOf(u.grants.map(({ value }) => value));
    qualifyingGrants(u.grants, legs.unknown).forEach((grant) => unknown.add(grant));
    const row = unitRow(u.unit, legs, u.grants);
    if (row) rows.push(row);
  }
  if (unknown.size > 0) {
    const grants = [...unknown];
    const values = [...new Set(grants.map(({ value }) => value))];
    rows.push({
      category: "exposure",
      name: "lethal trifecta: unclassified grants",
      status: "warn",
      severity: "low",
      detail: `kit cannot place ${values.slice(0, 5).map(shown).join(", ")} as input, private data or way out, so it counts none of them`,
      suggestion: "check by hand whether any of these reads outside text or sends data out",
      ...grantEvidence(grants, "low", "agent-unclassified-grant"),
    });
  }
  if (rows.length === 0) {
    rows.push({
      category: "exposure",
      name: "lethal trifecta",
      status: "pass",
      detail: `no Claude Code session or subagent holds untrusted input, private data and a way out together in its declared grants (${units.length} unit(s) checked: ~/.claude/settings.json, .claude/settings.json, .claude/settings.local.json and the agents in .claude/agents). Other harnesses' rules are listed with their class under "agent rules", not counted here. Approvals and auto mode decided at run time are not visible here`,
    });
  }
  return rows;
}
