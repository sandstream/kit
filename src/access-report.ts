/**
 * `kit access`: who and what has privileged access, from what kit can read on this machine and in this
 * repository (kit-research `keeper-privileged-access-vs-kit`; the owner's decision of 2026-12-25).
 *
 * A join of readers kit already has, for the question "who has privileged access right now?":
 *   - agents: Codex and Claude Code settings that let an agent write without a prompt;
 *   - MCP servers that are handed a credential, or run with their confirmations off;
 *   - a live approval in this project, with its expiry;
 *   - workflow jobs that hold a secret, a write token or an identity token;
 *   - with `github`, the people with admin rights on the repository.
 * What was not read is part of the answer: `notRead` always names it. Names only, never a value. No
 * model, and no network without `github`.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { claudeDesktopConfig } from "./agent-audit-claude-desktop.js";
import { userMcpPlaces } from "./agent-audit-user.js";
import {
  claudeServerBlocks,
  codexServerBlocks,
  configBlocks,
  jsonServerBlocks,
  type ServerBlock,
} from "./agent-audit-user-mcp.js";
import { runCodexApprovals } from "./agent-codex-approvals.js";
import { runAgentTrifecta } from "./agent-trifecta.js";
import { repositoryAdmins } from "./branch-protection-audit.js";
import { elevationIsActive, readElevation } from "./elevation.js";
import { jobAccess } from "./gha-install-scripts.js";
import { confirmationsOff } from "./mcp-confirmations.js";
import { pathsReadBy, projectRel } from "./utils/harness-paths.js";

interface AccessEntry {
  kind: "agent" | "mcp-server" | "approval" | "workflow" | "person";
  who: string;
  has: string;
  source: string;
}

export interface AccessReport {
  schema: "kit-access/1";
  at: string;
  entries: AccessEntry[];
  notRead: string[];
}

const CREDENTIAL_NAME =
  /(?:KEY|TOKEN|SECRET|PASS(?:WORD|WD)?|PWD|CREDENTIALS?|DSN|KSM_CONFIG(?:_BASE64)?)$|^(?:PROXY-)?AUTHORIZATION$/i;
const CREDENTIAL_FLAG = /^--?[\w-]*(?:key|token|secret|password)$/i;

/** The names under which a server entry is given a credential: variables, headers and flags. */
export function credentialNames(entry: Record<string, unknown>): string[] {
  const keys = [entry.env, entry.environment, entry.headers, entry.http_headers].flatMap((v) =>
    v && typeof v === "object" ? Object.keys(v) : [],
  );
  const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
  // `docker run -e NAME[=value]` and `--api-key=value`: the part before `=` is the name.
  const named = args.map((a) => a.split("=")[0]!);
  const found = [...keys, ...named].filter(
    (n) => CREDENTIAL_NAME.test(n) || CREDENTIAL_FLAG.test(n),
  );
  return [...new Set(found.filter((n) => /^[\w-]+$/.test(n)))];
}

function serverEntries(blocks: ServerBlock[]): AccessEntry[] {
  return blocks.flatMap(({ servers, shown }) =>
    Object.entries(servers).flatMap(([name, raw]) => {
      if (!raw || typeof raw !== "object") return [];
      const entry = raw as Record<string, unknown>;
      const names = credentialNames(entry);
      const off = confirmationsOff(entry);
      const has = [
        ...(names.length ? [`a credential: ${names.join(", ")}`] : []),
        ...(off ? [`confirmations off: ${off}`] : []),
      ];
      if (has.length === 0) return [];
      return [{ kind: "mcp-server" as const, who: name, has: has.join("; "), source: shown }];
    }),
  );
}

/** Every MCP server block kit can read, and the configs it could not. */
function mcpBlocks(root: string, home: string): { blocks: ServerBlock[]; unread: string[] } {
  const blocks: ServerBlock[] = [];
  const unread: string[] = [];
  const read = (file: string, shown: string, parse: (t: string) => ServerBlock[] | null) => {
    const found = configBlocks(file, parse);
    if (found) blocks.push(...found);
    else unread.push(`${shown} (unreadable)`);
  };
  const project = pathsReadBy("agent-audit", { surface: "mcp", base: "project", shape: "file" });
  for (const rel of new Set(project.map(projectRel))) {
    if (rel.endsWith(".toml")) read(join(root, rel), rel, (t) => codexServerBlocks(t, rel, root));
    else
      for (const key of ["mcpServers", "servers", "mcp"])
        read(join(root, rel), rel, (t) => jsonServerBlocks(t, rel, root, key));
  }
  const user = userMcpPlaces(root, home, process.env);
  read(user.claude.file, user.claude.shown, (t) =>
    claudeServerBlocks(t, user.claude.shown, home, root),
  );
  read(user.codex.file, user.codex.shown, (t) => codexServerBlocks(t, user.codex.shown, root));
  for (const o of user.others)
    read(o.file, o.shown, (t) => jsonServerBlocks(t, o.shown, root, o.key));
  const desktop = claudeDesktopConfig(home, process.env, process.platform);
  read(desktop.path, desktop.shown, (t) => jsonServerBlocks(t, desktop.shown, root));
  return { blocks, unread: [...new Set(unread)] };
}

function agentEntries(root: string, home: string): AccessEntry[] {
  return [...runCodexApprovals(root, home, process.env), ...runAgentTrifecta(root, home)]
    .filter((r) => /^(?:write access without confirmation|approvals off|sandbox off):/.test(r.name))
    .map((r) => {
      const [has, who] = [r.name.slice(0, r.name.indexOf(":")), r.name.replace(/^[^:]*:\s*/, "")];
      return { kind: "agent" as const, who, has, source: r.detail ?? "" };
    });
}

function workflowEntries(root: string): AccessEntry[] {
  const dir = join(root, ".github", "workflows");
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => /\.ya?ml$/.test(f))
    .sort()
    .flatMap((f) =>
      jobAccess(readFileSync(join(dir, f), "utf8")).map(({ job, held }) => ({
        kind: "workflow" as const,
        who: `${f} / ${job}`,
        has: held.join("; "),
        source: `.github/workflows/${f}`,
      })),
    );
}

async function approvalEntries(root: string): Promise<AccessEntry[]> {
  const state = await readElevation(root);
  if (!state || !elevationIsActive(state)) return [];
  const has = `approval for "${state.scope}" until ${state.expiresAt}`;
  return [{ kind: "approval", who: state.granter, has, source: `kit auth (${state.method})` }];
}

const NEVER_READ = [
  "people, keys and roles in cloud accounts",
  "organisation owners and team membership on the forge",
  "the vault's own access list",
  "other machines, and servers people reach with SSH",
  "agent harnesses whose settings kit does not read (`kit agent-audit` names them)",
];

/** Read everything. `github` asks the forge for the repository's admins with the project's token. */
export async function readAccess(
  root: string,
  opts: { home?: string; github?: boolean } = {},
): Promise<AccessReport> {
  const home = opts.home ?? homedir();
  const mcp = mcpBlocks(root, home);
  const notRead = [...mcp.unread];
  const people: AccessEntry[] = [];
  if (opts.github) {
    const admins = await repositoryAdmins(root);
    if (typeof admins === "string") notRead.push(`admins of the repository: ${admins}`);
    else
      for (const who of admins)
        people.push({ kind: "person", who, has: "admin on the repository", source: "GitHub" });
  } else notRead.push("admins of the repository (add --github)");
  return {
    schema: "kit-access/1",
    at: new Date().toISOString(),
    entries: [
      ...agentEntries(root, home),
      ...serverEntries(mcp.blocks),
      ...(await approvalEntries(root)),
      ...workflowEntries(root),
      ...people,
    ],
    notRead: [...notRead, ...NEVER_READ],
  };
}
