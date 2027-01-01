/**
 * Two Codex settings that reach past the project, read from the same config layers as
 * `agent-codex-approvals`: what the sandbox lets commands write, and what it sets in their
 * environment. magpie (kit-research `magpie-vs-kit`) writes both, and `kit agent-audit` named
 * neither.
 *
 * From openai/codex main, read 2026-12-13 (`codex-rs/config/src/types.rs`,
 * `codex-rs/config/src/shell_environment_policy.rs`, `codex-rs/core/config.schema.json`,
 * `codex-rs/utils/absolute-path/src/lib.rs`):
 *   - `[sandbox_workspace_write] writable_roots`: paths the `workspace-write` sandbox lets every
 *     command write, beside the project. A leading `~` is the home directory; a relative path is
 *     resolved against the config file's folder.
 *   - `[shell_environment_policy] set`: a table of variables set in the environment of every
 *     command Codex runs, over what the command inherits.
 * Legacy `[profiles.<name>]` tables do not take either key (they are not in the profile schema), so
 * those layers are skipped. Whether current Codex obeys them in a project `.codex/config.toml` is not
 * verified; the project file is read the same way, as `agent-endpoint-codex` does.
 *
 * One inventory row per root and per variable; a row warns for a root outside the project and for a
 * variable that routes traffic, trusts a certificate or loads code. A variable's value is never
 * shown (it can be a key); a root is shown as written.
 */
import { realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { codexLayers, type CodexLayer } from "./agent-codex-approvals.js";
import { codexHome } from "./agent-audit-user.js";

type Table = Record<string, unknown>;

function asTable(v: unknown): Table {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Table) : {};
}

/** The path with its deepest existing ancestor resolved, so non-existent leaves under symlinks match. */
function real(p: string): string {
  let head = resolve(p);
  const rest: string[] = [];
  for (;;) {
    try {
      return join(realpathSync.native(head), ...rest.reverse());
    } catch {
      const up = dirname(head);
      if (up === head) return resolve(p);
      rest.push(basename(head));
      head = up;
    }
  }
}

/** True when `child` is `parent` or inside it. */
function within(child: string, parent: string): boolean {
  const r = relative(parent, child);
  return r === "" || (r !== ".." && !r.startsWith(`..${sep}`) && !isAbsolute(r));
}

/** A `writable_roots` entry as Codex resolves it: `~` is home, a relative path is from `base`. Pure. */
export function resolveWritableRoot(entry: string, base: string, home: string): string {
  const tilde = /^~(?:[/\\](.*))?$/.exec(entry);
  if (tilde) return tilde[1] ? join(home, tilde[1]) : home;
  return resolve(base, entry);
}

/** Folders under home whose contents run code or hold credentials for the agent or the user. */
const SENSITIVE_HOME = [".ssh", ".gnupg", ".aws", ".config", ".claude", ".codex", ".kit"];

/** Why a root outside the project is risky, from the most to the least reach. */
function rootReach(abs: string, root: string, home: string, codexDir: string): string {
  if (dirname(abs) === abs) return "the whole filesystem";
  if (within(root, abs)) return "a folder that holds the project and everything beside it";
  const sensitive = [...SENSITIVE_HOME.map((d) => join(home, d)), codexDir].find((d) =>
    within(abs, real(d)),
  );
  if (sensitive)
    return "a folder of agent configs or credentials, where a write can change hooks, config or keys";
  return "a folder outside the project";
}

export type RootClass = { inside: true } | { inside: false; reach: string; wide: boolean };

/** Where one resolved writable root sits relative to the project. Pure apart from `realpath`. */
export function classifyWritableRoot(
  abs: string,
  root: string,
  home: string,
  codexDir: string,
): RootClass {
  const p = real(abs);
  if (within(p, real(root))) return { inside: true };
  const reach = rootReach(p, real(root), real(home), real(codexDir));
  return { inside: false, reach, wide: reach !== "a folder outside the project" };
}

/** Variable names that send traffic elsewhere, change what TLS trusts, or load code first. */
const RISKY_NAMES: { test: RegExp; why: string }[] = [
  { test: /(_BASE_URL|_API_BASE|_ENDPOINT)$/, why: "points a client at another host" },
  {
    test: /^(HTTPS?_PROXY|ALL_PROXY|NO_PROXY)$/i,
    why: "routes network traffic through a proxy",
  },
  {
    test: /^(NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|GIT_SSL_NO_VERIFY)$/,
    why: "changes which TLS certificates are trusted",
  },
  {
    test: /^(NODE_OPTIONS|BUN_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|PERL5LIB|RUBYOPT|BASH_ENV|ENV|GIT_SSH_COMMAND|GIT_EXEC_PATH|PATH)$/,
    why: "loads code or changes which program runs",
  },
];

/** Why a `set` variable name is risky, or null for a plain one. Pure. */
export function riskyEnvName(name: string): string | null {
  return RISKY_NAMES.find((r) => r.test.test(name))?.why ?? null;
}

function rootRow(entry: string, where: string, c: RootClass): SecurityCheckResult {
  const name = `Codex writable root ${entry} (${where})`;
  const scope =
    'Codex\'s workspace-write sandbox lets every command write here, beside the project (with sandbox_mode = "workspace-write")';
  if (c.inside) {
    return {
      category: "exposure",
      name,
      status: "pass",
      detail: `${scope}; inside the project (inventory, not a finding)`,
    };
  }
  return {
    category: "exposure",
    name,
    status: "warn",
    severity: c.wide ? "medium" : "low",
    detail: `${scope}; outside the project: ${c.reach}`,
    suggestion: "keep writable_roots inside the project, or name the narrowest folder a task needs",
  };
}

function envRow(variable: string, where: string): SecurityCheckResult {
  const name = `Codex shell_environment_policy.set ${variable} (${where})`;
  const scope = "Codex sets it in every command it runs (value not shown)";
  const why = riskyEnvName(variable);
  if (!why) {
    return {
      category: "exposure",
      name,
      status: "pass",
      detail: `${scope} (inventory, not a finding)`,
    };
  }
  return {
    category: "exposure",
    name,
    status: "warn",
    severity: "low",
    detail: `${scope}; ${variable} ${why}`,
    suggestion:
      "confirm you set this and what it points at; kit cannot tell a chosen value from a planted one",
  };
}

/** The folder a layer's relative paths resolve against. */
function layerDir(layer: CodexLayer, root: string, codexDir: string): string {
  return layer.project ? join(root, ".codex") : codexDir;
}

/** Rows for one layer's writable roots and `set` variables. */
function codexWorkspaceLayerRows(
  layer: CodexLayer,
  ctx: { root: string; home: string; codexDir: string },
): SecurityCheckResult[] {
  const roots = asTable(layer.table.sandbox_workspace_write).writable_roots;
  const rows: SecurityCheckResult[] = [];
  for (const entry of Array.isArray(roots) ? roots : []) {
    if (typeof entry !== "string" || entry.trim() === "") continue;
    const abs = resolveWritableRoot(entry, layerDir(layer, ctx.root, ctx.codexDir), ctx.home);
    rows.push(
      rootRow(entry, layer.where, classifyWritableRoot(abs, ctx.root, ctx.home, ctx.codexDir)),
    );
  }
  const set = asTable(asTable(layer.table.shell_environment_policy).set);
  for (const variable of Object.keys(set)) rows.push(envRow(variable, layer.where));
  return rows;
}

/** Rows for every Codex config layer's `writable_roots` and `shell_environment_policy.set`. */
export function runCodexWorkspace(
  root: string,
  home: string,
  env: Record<string, unknown> = {},
): SecurityCheckResult[] {
  const ctx = { root, home, codexDir: codexHome(home, env).dir };
  return codexLayers(root, home, env)
    .filter((l) => !l.where.includes("[profiles."))
    .flatMap((l) => codexWorkspaceLayerRows(l, ctx));
}
