/**
 * Codex with its approvals or sandbox turned off in saved config, the counterpart of Claude Code's
 * `permissions.defaultMode: "bypassPermissions"`, which `runAgentTrifecta` reports as "write access
 * without confirmation: main session". A Codex config with `approval_policy = "never"` and
 * `sandbox_mode = "danger-full-access"` gave no row at all.
 *
 * Keys, from developers.openai.com/codex/config-reference (read 2026-11-28):
 *   - `approval_policy`: `on-request | never | { granular = {...} }`; `never` runs commands
 *     without pausing for approval. A granular table auto-rejects prompts, so it is not flagged.
 *   - `sandbox_mode`: `read-only | workspace-write | danger-full-access`.
 *   - `default_permissions`: built-ins `:read-only`, `:workspace`, `:danger-full-access`.
 *   - `approvals_reviewer`: `user | auto_review` (legacy `guardian_subagent`). From
 *     developers.openai.com/codex/auto-review (read 2026-11-29): with `auto_review`, "Codex routes
 *     that approval request to a separate reviewer agent instead of stopping for a person", which
 *     covers sandbox escalations, network requests and `prompt` command rules. No person approves,
 *     so it counts as approvals off. It is what `codex --approve-for-me` sets (openai/codex
 *     065e18b0, codex-rs/utils/cli/src/shared_options.rs), with `approval_policy = "on-request"`
 *     and `sandbox_mode = "workspace-write"`.
 * Layers, from developers.openai.com/codex/config-advanced:
 *   - `$CODEX_HOME/config.toml` (default `~/.codex`), and `--profile <name>` overlays
 *     `$CODEX_HOME/<name>.config.toml`. Codex before 0.134.0 read `[profiles.<name>]` tables in
 *     `config.toml` instead; those tables are still reported, since an older Codex obeys them.
 *   - project `.codex/config.toml`, loaded once the project is trusted. Codex ignores `profile`
 *     and `profiles` there, so profile tables in a project file are not reported.
 *
 * Read-only and fail-open per file: a file that is missing or does not parse gives no row.
 */
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { SecurityCheckResult } from "./check-security.js";
import { codexHome } from "./agent-audit-user.js";

type Table = Record<string, unknown>;

/** `approvals_reviewer` values that route approval requests to a model instead of a person. */
const MODEL_REVIEWERS = new Set(["auto_review", "guardian_subagent"]);

/** What one config layer turns off, after laying it over `base`. Pure. */
export function codexApprovalsOff(
  layer: Table,
  base: Table = {},
): { approvals: boolean; sandbox: boolean; reviewer: boolean; keys: string[] } {
  const keys: string[] = [];
  if (layer.approval_policy === "never") keys.push('approval_policy = "never"');
  if (MODEL_REVIEWERS.has(String(layer.approvals_reviewer))) {
    keys.push(`approvals_reviewer = "${String(layer.approvals_reviewer)}"`);
  }
  if (layer.sandbox_mode === "danger-full-access") keys.push('sandbox_mode = "danger-full-access"');
  if (layer.default_permissions === ":danger-full-access") {
    keys.push('default_permissions = ":danger-full-access"');
  }
  const merged = { ...base, ...layer };
  const never = merged.approval_policy === "never";
  // With `never` there is nothing to review: the policy alone already says no one approves.
  const reviewer = !never && MODEL_REVIEWERS.has(String(merged.approvals_reviewer));
  return {
    approvals: never || reviewer,
    reviewer,
    sandbox:
      merged.sandbox_mode === "danger-full-access" ||
      merged.default_permissions === ":danger-full-access",
    keys,
  };
}

function readToml(path: string): Table | null {
  if (!existsSync(path)) return null;
  try {
    return parseToml(readFileSync(path, "utf8")) as Table;
  } catch {
    return null;
  }
}

function asTable(v: unknown): Table {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Table) : {};
}

/** The row for one layer, or null when the layer itself turns nothing off. */
function layerRow(where: string, layer: Table, base: Table): SecurityCheckResult | null {
  const off = codexApprovalsOff(layer, base);
  if (off.keys.length === 0) return null;
  const set = off.keys.join(" and ");
  if (off.approvals && off.sandbox) {
    return {
      category: "exposure",
      name: `write access without confirmation: Codex ${where}`,
      status: "warn",
      severity: "medium",
      detail: `${set}: Codex runs every command without a prompt and outside its sandbox, like Claude Code's bypassPermissions`,
      suggestion:
        'set approval_policy = "on-request" and sandbox_mode = "workspace-write"; run unattended only where the person chose it',
    };
  }
  return {
    category: "exposure",
    name: `${off.approvals ? "approvals off" : "sandbox off"}: Codex ${where}`,
    status: "warn",
    severity: "low",
    ...approvalsOffText(set, off),
  };
}

function approvalsOffText(
  set: string,
  off: { approvals: boolean; reviewer: boolean },
): { detail: string; suggestion: string } {
  if (off.reviewer) {
    return {
      detail: `${set}: a reviewer model, not a person, decides the approval requests Codex raises (sandbox escalations, network access, prompt rules), so commands outside its sandbox can run with nobody approving them`,
      suggestion:
        'set approvals_reviewer = "user" so a person decides; run under auto-review only where the person chose it',
    };
  }
  if (off.approvals) {
    return {
      detail: `${set}: Codex runs commands without a prompt; only its sandbox limits what they reach`,
      suggestion:
        'set approval_policy = "on-request", or keep sandbox_mode = "workspace-write" or stricter',
    };
  }
  return {
    detail: `${set}: commands Codex runs are not sandboxed; only its approval prompts stand in the way`,
    suggestion: 'set sandbox_mode = "workspace-write" and keep approval_policy = "on-request"',
  };
}

function sameDir(a: string, b: string): boolean {
  const real = (p: string): string => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };
  return real(a) === real(b);
}

/** Profile files in the Codex home: `<name>.config.toml`, names of letters, digits, `-` and `_`. */
function profileFiles(dir: string): string[] {
  try {
    return readdirSync(dir)
      .filter((f) => /^[A-Za-z0-9_-]+\.config\.toml$/.test(f))
      .sort();
  } catch {
    return [];
  }
}

/** One Codex config layer: where it is shown, its table, the user table under it, and whether it is the project file. */
export interface CodexLayer {
  where: string;
  table: Table;
  base: Table;
  project: boolean;
}

/**
 * Every Codex config layer an agent started from `root` may obey: the user `config.toml`, its legacy
 * `[profiles.<name>]` tables, each `<name>.config.toml` profile file and the project
 * `.codex/config.toml`. A file that is missing or does not parse is left out.
 */
export function codexLayers(
  root: string,
  home: string,
  env: Record<string, unknown> = {},
): CodexLayer[] {
  const codex = codexHome(home, env);
  const user = readToml(join(codex.dir, "config.toml")) ?? {};
  const layers: CodexLayer[] = [
    { where: `${codex.shown}/config.toml`, table: user, base: {}, project: false },
  ];
  for (const [name, table] of Object.entries(asTable(user.profiles))) {
    const where = `${codex.shown}/config.toml [profiles.${name}]`;
    layers.push({ where, table: asTable(table), base: user, project: false });
  }
  for (const file of profileFiles(codex.dir)) {
    const layer = readToml(join(codex.dir, file));
    const where = `${codex.shown}/${file} (--profile ${file.slice(0, -".config.toml".length)})`;
    if (layer) layers.push({ where, table: layer, base: user, project: false });
  }
  // Run from the home directory, the project file is the user file: report it once.
  const project = sameDir(join(root, ".codex"), codex.dir)
    ? null
    : readToml(join(root, ".codex", "config.toml"));
  if (project)
    layers.push({ where: ".codex/config.toml", table: project, base: user, project: true });
  return layers;
}

/** Rows for Codex config layers under `root` and the Codex home that turn approvals or the sandbox off. */
export function runCodexApprovals(
  root: string,
  home: string,
  env: Record<string, unknown> = {},
): SecurityCheckResult[] {
  return codexLayers(root, home, env)
    .map((l) => layerRow(l.where, l.table, l.base))
    .filter((r): r is SecurityCheckResult => r !== null);
}
