/**
 * The `agent workflow owner` row of `kit check`: does a named person or team own this repo's agent
 * workflow?
 *
 * kit-research `anthropic-fde-agents-playbook-vs-kit`: the playbook gives every agent workflow a
 * named owner who answers for what it does. kit installed the gates and checked the hooks, but no
 * row asked who owns `.claude/`, `AGENTS.md` or a Codex hook file, so an agent workflow nobody
 * answers for passed `kit check`.
 *
 * - **Agent config files** are the tracked and unignored files an agent harness runs or obeys
 *   (`agentFileKind`, the list `kit security verify-pull` names, without CI workflows, git hooks,
 *   editor tasks, dev containers and direnv), plus GitHub Copilot's `.github/hooks/`.
 * - **Passes** when `[agent] owner` is set in `.kit.toml`, or when CODEOWNERS names an owner for
 *   every agent config file (GitHub's rule: the last matching line wins, and a line with no owner
 *   clears the owner).
 * - **Warns** (low) when neither holds, naming the files with no owner. It never fails: who owns a
 *   workflow is the owner's call, and the row only asks that someone is named.
 * - **Skips** when the checkout has no agent config file, or is not a git work tree.
 *
 * Read-only and deterministic: it lists files with `git ls-files`, reads CODEOWNERS and `.kit.toml`,
 * and runs nothing else.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { agentFileKind } from "./pull-agent-files.js";
import { CODEOWNERS_PATHS, ownerFor, parseCodeowners } from "./repomap/ownership.js";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "agent workflow owner";

/** Kinds `agentFileKind` names that are not an agent harness's own configuration. */
const NOT_AGENT = new Set([
  "CI workflow",
  "git hook",
  "editor tasks (can run when the folder opens)",
  "dev container (runs commands on create)",
  "direnv (runs on cd)",
]);

/** True for a repo-relative, `/`-separated path an agent harness runs or obeys. */
export function isAgentConfigFile(path: string): boolean {
  if (path.startsWith(".github/hooks/")) return true;
  const kind = agentFileKind(path);
  return kind !== null && !NOT_AGENT.has(kind);
}

/** Tracked and unignored files, `/`-separated; null when `root` is not a git work tree. */
function listFiles(root: string): string[] | null {
  const run = spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    cwd: root,
    encoding: "utf8",
    timeout: 30_000,
  });
  if (run.status !== 0 || typeof run.stdout !== "string") return null;
  return [...new Set(run.stdout.split("\0").filter(Boolean))].sort();
}

/** The first CODEOWNERS file GitHub would read, or null. */
function codeowners(root: string): { file: string; text: string } | null {
  for (const file of CODEOWNERS_PATHS) {
    try {
      return { file, text: readFileSync(resolve(root, file), "utf8") };
    } catch {
      // not here; GitHub tries the next location
    }
  }
  return null;
}

/** `[agent] owner` from `.kit.toml`, or null when unset, blank or the config does not load. */
async function configuredOwner(root: string): Promise<string | null> {
  try {
    const { loadConfig } = await import("./config.js");
    const owner = (await loadConfig(resolve(root, ".kit.toml"))).agent?.owner?.trim();
    return owner ? owner : null;
  } catch {
    return null;
  }
}

/**
 * The row. `owner` is `[agent] owner`; left undefined it is read from `.kit.toml`. `files` is the
 * repo's file list; left undefined it comes from `git ls-files`.
 */
export async function checkAgentOwner(
  root: string = process.cwd(),
  owner?: string | null,
  files?: string[],
): Promise<SecurityCheckResult> {
  const base = { category: "governance", name: NAME } as const;
  const listed = files ?? listFiles(root);
  if (listed === null) return { ...base, status: "skip", detail: "not a git work tree" };
  const agentFiles = listed.filter(isAgentConfigFile);
  if (agentFiles.length === 0)
    return { ...base, status: "skip", detail: "no agent config files in this checkout" };
  const named = owner === undefined ? await configuredOwner(root) : owner?.trim() || null;
  if (named)
    return {
      ...base,
      status: "pass",
      detail: `${named} owns the agent workflow ([agent] owner in .kit.toml, ${agentFiles.length} agent config file(s))`,
    };
  const co = codeowners(root);
  const rules = co ? parseCodeowners(co.text) : [];
  const unowned = agentFiles.filter((f) => ownerFor(f, rules).length === 0);
  if (co && unowned.length === 0)
    return {
      ...base,
      status: "pass",
      detail: `${co.file} names an owner for all ${agentFiles.length} agent config file(s)`,
    };
  const shown = unowned.slice(0, 5).join(", ") + (unowned.length > 5 ? ", …" : "");
  return {
    ...base,
    status: "warn",
    severity: "low",
    detail: `${unowned.length} of ${agentFiles.length} agent config file(s) have no named owner: ${shown}`,
    files: unowned,
    suggestion: `Name who answers for the agent workflow: set [agent] owner = "<person or team>" in .kit.toml, or cover the files in ${co?.file ?? ".github/CODEOWNERS"} (for example: /.claude/ @team)`,
  };
}
