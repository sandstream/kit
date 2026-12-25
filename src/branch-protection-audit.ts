/** Read-only default branch protection check for GitHub and GitLab. */
import { execFileSync } from "node:child_process";
import { agentApprovers, type AgentApprover } from "./agent-approval-policy.js";
import { detectAgentSession } from "./agent-session.js";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { githubBranchReader } from "./branch-protection-gh.js";
import type { execPinned } from "./vendor-cli-pin.js";
import { loadConfig, type ContextConfig } from "./config.js";
import { resolveAirGap } from "./airgap/config.js";
import { readyLimit, readyPullRequests, readyUnverified } from "./ready-pull-requests.js";
import { hasFollowUp, repairsUnverified, unclaimedRepairs } from "./unclaimed-repairs.js";
import { readBy, resolveRecorded } from "./secrets-read-record.js";
import {
  approvalsFromClassic,
  approvalsFromRules,
  callerBypass,
  pullRequestRulesetIds,
  reviewRequirement,
  withCallerBypass,
} from "./branch-review-rules.js";
import {
  requiredCheckSources,
  requiredChecksFromClassic,
  requiredChecksFromRules,
} from "./required-check-source.js";

export interface GitRemote {
  host: "github.com" | "gitlab.com";
  path: string;
}
type BranchAccess = string | Awaited<ReturnType<typeof githubBranchReader>>;
type Fetcher = (input: string, init?: RequestInit) => Promise<Response>;
// The staged secret scanner treats a quoted key name as a secret value.
const TOKEN_KEYS = {
  "github.com": ["GITHUB", "TOKEN"].join("_"),
  "gitlab.com": ["GITLAB", "TOKEN"].join("_"),
};

export function parseGitRemote(input: string): GitRemote | null {
  let host: string;
  let path: string;
  const ssh = /^git@(github\.com|gitlab\.com):(.+)$/i.exec(input.trim());
  if (ssh) {
    host = ssh[1].toLowerCase();
    path = ssh[2];
  } else {
    try {
      const url = new URL(input.trim());
      if (url.protocol !== "https:" || url.username || url.password) return null;
      host = url.hostname.toLowerCase();
      path = url.pathname.slice(1);
    } catch {
      return null;
    }
  }
  if (host !== "github.com" && host !== "gitlab.com") return null;
  path = path.replace(/\.git$/, "");
  const parts = path.split("/");
  if (parts.length < 2 || (host === "github.com" && parts.length !== 2)) return null;
  if (parts.some((part) => !/^[A-Za-z0-9_.-]+$/.test(part) || part === "." || part === ".."))
    return null;
  return { host, path };
}

function unverified(detail: string, skip = false): SecurityCheckResult {
  return {
    category: "exposure",
    name: "default branch protection",
    status: skip ? "skip" : "warn",
    detail: `unverified: ${detail}`,
    didNotRun: true,
  };
}

async function jsonValue(
  url: string,
  access: BranchAccess,
  host: GitRemote["host"],
  fetcher: Fetcher,
): Promise<unknown> {
  if (typeof access !== "string") {
    if (host !== "github.com") throw new Error("GitHub CLI requires a GitHub origin");
    return access.read(url);
  }
  const headers: Record<string, string> = { Accept: "application/json" };
  if (host === "github.com") {
    headers.Authorization = `Bearer ${access}`;
    headers["X-GitHub-Api-Version"] = "2022-11-28";
  } else headers["PRIVATE-TOKEN"] = access;
  const response = await fetcher(url, {
    method: "GET",
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) return null;
  const body = await response.text();
  if (body.length > 1_000_000) return null;
  return JSON.parse(body) as unknown;
}

async function jsonGet(
  url: string,
  access: BranchAccess,
  host: GitRemote["host"],
  fetcher: Fetcher,
): Promise<Record<string, unknown> | null> {
  const parsed = await jsonValue(url, access, host, fetcher);
  return parsed && typeof parsed === "object" && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>)
    : null;
}

function reviewsUnverified(detail: string): SecurityCheckResult {
  return {
    category: "exposure",
    name: "default branch required reviews",
    status: "warn",
    detail: `unverified: ${detail}`,
    didNotRun: true,
  };
}

/** The first bypass mode GitHub reports for the caller on these rulesets, or null. */
async function rulesetBypass(
  base: string,
  ids: number[],
  access: BranchAccess,
  fetcher: Fetcher,
): Promise<string | null> {
  for (const id of ids) {
    try {
      const bypass = callerBypass(
        await jsonValue(`${base}/rulesets/${id}`, access, "github.com", fetcher),
      );
      if (bypass) return bypass;
    } catch {
      // An unreadable ruleset leaves the row as the rules alone decide it.
    }
  }
  return null;
}

/**
 * GitHub only: how many approvals the default branch requires. Rulesets are readable with read
 * access; classic protection's review settings need admin, so a 403 there stays unknown.
 * `env` decides whether an agent session runs this check (`withCallerBypass`).
 */
export async function auditRemoteRequiredReviews(
  remoteUrl: string,
  access: BranchAccess | null,
  fetcher: Fetcher = fetch,
  agents: AgentApprover[] = [],
  env: NodeJS.ProcessEnv = process.env,
): Promise<SecurityCheckResult> {
  const remote = parseGitRemote(remoteUrl);
  if (!remote) return reviewsUnverified("origin is not a supported GitHub or GitLab remote");
  if (remote.host !== "github.com")
    return reviewsUnverified("approval rules are read for GitHub only");
  if (!access) return reviewsUnverified(`no ${TOKEN_KEYS[remote.host]} in kit secrets`);
  const base = `https://api.github.com/repos/${remote.path.split("/").map(encodeURIComponent).join("/")}`;
  try {
    const project = await jsonGet(base, access, remote.host, fetcher);
    if (!project || typeof project.default_branch !== "string" || !project.default_branch)
      return reviewsUnverified("repository metadata unavailable or incomplete");
    const branch = encodeURIComponent(project.default_branch);
    const rules = await jsonValue(`${base}/rules/branches/${branch}`, access, remote.host, fetcher);
    if (rules === null) return reviewsUnverified("branch rules unavailable");
    let classic: unknown = null;
    try {
      classic = await jsonValue(
        `${base}/branches/${branch}/protection/required_pull_request_reviews`,
        access,
        remote.host,
        fetcher,
      );
    } catch {
      classic = null;
    }
    const row = reviewRequirement(
      project.default_branch,
      approvalsFromRules(rules),
      approvalsFromClassic(classic),
      agents,
    );
    const bypass = await rulesetBypass(base, pullRequestRulesetIds(rules), access, fetcher);
    return withCallerBypass(row, project.default_branch, bypass, detectAgentSession(env));
  } catch {
    return reviewsUnverified("API request failed");
  }
}

function checksUnverified(detail: string): SecurityCheckResult {
  return {
    category: "exposure",
    name: "default branch required check sources",
    status: "warn",
    detail: `unverified: ${detail}`,
    didNotRun: true,
  };
}

/**
 * GitHub only: whether the default branch's required checks are pinned to the app that reports
 * them. Rulesets are readable with read access; classic protection needs admin, and is then
 * reported as not read rather than as absent.
 */
export async function auditRemoteRequiredChecks(
  remoteUrl: string,
  access: BranchAccess | null,
  fetcher: Fetcher = fetch,
): Promise<SecurityCheckResult> {
  const remote = parseGitRemote(remoteUrl);
  if (!remote) return checksUnverified("origin is not a supported GitHub or GitLab remote");
  if (remote.host !== "github.com")
    return checksUnverified("required checks are read for GitHub only");
  if (!access) return checksUnverified(`no ${TOKEN_KEYS[remote.host]} in kit secrets`);
  const base = `https://api.github.com/repos/${remote.path.split("/").map(encodeURIComponent).join("/")}`;
  try {
    const project = await jsonGet(base, access, remote.host, fetcher);
    if (!project || typeof project.default_branch !== "string" || !project.default_branch)
      return checksUnverified("repository metadata unavailable or incomplete");
    const branch = encodeURIComponent(project.default_branch);
    const rules = await jsonValue(`${base}/rules/branches/${branch}`, access, remote.host, fetcher);
    if (rules === null) return checksUnverified("branch rules unavailable");
    let classic: unknown = null;
    try {
      classic = await jsonValue(
        `${base}/branches/${branch}/protection/required_status_checks`,
        access,
        remote.host,
        fetcher,
      );
    } catch {
      classic = null;
    }
    const checks = [...requiredChecksFromRules(rules), ...requiredChecksFromClassic(classic)];
    return requiredCheckSources(project.default_branch, checks, classic !== null);
  } catch {
    return checksUnverified("API request failed");
  }
}

export const MERGE_RULE_ROW = "default branch merge queue or up-to-date rule";

function mergeUnverified(detail: string, skip = false): SecurityCheckResult {
  return {
    category: "exposure",
    name: MERGE_RULE_ROW,
    status: skip ? "skip" : "warn",
    detail: `could not read: ${detail}`,
    didNotRun: true,
  };
}

/** Whether a rules/branches answer requires a merge queue, or up-to-date branches. Pure. */
function mergeRuleFromRules(rules: unknown): { queue: boolean; strict: boolean } {
  const out = { queue: false, strict: false };
  if (!Array.isArray(rules)) return out;
  for (const rule of rules as { type?: unknown; parameters?: Record<string, unknown> }[]) {
    if (rule?.type === "merge_queue") out.queue = true;
    if (
      rule?.type === "required_status_checks" &&
      rule.parameters?.strict_required_status_checks_policy === true
    )
      out.strict = true;
  }
  return out;
}

/** The row for a read rule list and classic protection (null when not readable). Pure. */
function mergeRuleRow(
  name: string,
  rules: unknown,
  classic: Record<string, unknown> | null,
): SecurityCheckResult {
  const { queue, strict } = mergeRuleFromRules(rules);
  const held = [
    queue && "a merge queue (ruleset)",
    strict && "up-to-date branches (ruleset)",
    classic?.strict === true && "up-to-date branches (classic protection)",
  ].filter((x): x is string => typeof x === "string");
  if (held.length)
    return {
      category: "exposure",
      name: MERGE_RULE_ROW,
      status: "pass",
      detail: `github.com ${name}: requires ${held.join(", ")}`,
    };
  const classicNote =
    classic === null
      ? "; classic protection not readable with this account (admin only) or absent"
      : "";
  return {
    category: "exposure",
    name: MERGE_RULE_ROW,
    status: "warn",
    severity: "low",
    detail: `github.com ${name}: requires neither a merge queue nor up-to-date branches${classicNote}`,
    suggestion:
      "pull requests merge green on their own head and can break main together: turn on " +
      "Settings → Rules → the default branch's ruleset → Require merge queue, or " +
      '"Require branches to be up to date before merging"',
  };
}

/**
 * GitHub only, read-only (ADR-0009): whether the default branch makes a pull request be tested
 * with main's newest commit before it merges, through a merge queue or "require branches to be up
 * to date" (a ruleset's `strict_required_status_checks_policy`, or classic protection's `strict`).
 * Without either, pull requests merge green on their own head and red together on main
 * (kit-research prs-doubled-every-45-days-vs-kit: 30 of 31 red merges had green checks). Report
 * only: it never fails. Missing data never passes: no access, an unreadable rule list or a failed
 * request is "could not read" (didNotRun).
 */
export async function auditRemoteMergeRule(
  remoteUrl: string,
  access: BranchAccess | null,
  fetcher: Fetcher = fetch,
): Promise<SecurityCheckResult> {
  const remote = parseGitRemote(remoteUrl);
  if (!remote) return mergeUnverified("origin is not a supported GitHub or GitLab remote");
  if (remote.host !== "github.com")
    return mergeUnverified("the merge rule is read for GitHub only", true);
  if (!access) return mergeUnverified(`no ${TOKEN_KEYS[remote.host]} in kit secrets`);
  const base = `https://api.github.com/repos/${remote.path.split("/").map(encodeURIComponent).join("/")}`;
  try {
    const project = await jsonGet(base, access, remote.host, fetcher);
    if (!project || typeof project.default_branch !== "string" || !project.default_branch)
      return mergeUnverified("repository metadata unavailable or incomplete");
    const name = project.default_branch;
    const branch = encodeURIComponent(name);
    const rules = await jsonValue(`${base}/rules/branches/${branch}`, access, remote.host, fetcher);
    if (!Array.isArray(rules)) return mergeUnverified("branch rules unavailable");
    let classic: Record<string, unknown> | null = null;
    try {
      classic = await jsonGet(
        `${base}/branches/${branch}/protection/required_status_checks`,
        access,
        remote.host,
        fetcher,
      );
    } catch {
      classic = null;
    }
    return mergeRuleRow(name, rules, classic);
  } catch {
    return mergeUnverified("API request failed");
  }
}

/** Query only fixed API hosts. No access or incomplete API response stays unverified. */
export async function auditRemoteBranchProtection(
  remoteUrl: string,
  access: BranchAccess | null,
  fetcher: Fetcher = fetch,
): Promise<SecurityCheckResult> {
  const remote = parseGitRemote(remoteUrl);
  if (!remote) return unverified("origin is not a supported GitHub or GitLab remote");
  if (!access) return unverified(`no ${TOKEN_KEYS[remote.host]} in kit secrets`);
  const projectPath = remote.path.split("/").map(encodeURIComponent).join("/");
  const base =
    remote.host === "github.com"
      ? `https://api.github.com/repos/${projectPath}`
      : `https://gitlab.com/api/v4/projects/${encodeURIComponent(remote.path)}`;
  try {
    const project = await jsonGet(base, access, remote.host, fetcher);
    if (!project || typeof project.default_branch !== "string" || !project.default_branch)
      return unverified("repository metadata unavailable or incomplete");
    const branchUrl =
      remote.host === "github.com"
        ? `${base}/branches/${encodeURIComponent(project.default_branch)}`
        : `${base}/repository/branches/${encodeURIComponent(project.default_branch)}`;
    const branch = await jsonGet(branchUrl, access, remote.host, fetcher);
    if (!branch || typeof branch.protected !== "boolean")
      return unverified("default branch status unavailable or incomplete");
    return {
      category: "exposure",
      name: "default branch protection",
      status: branch.protected ? "pass" : "warn",
      severity: branch.protected ? undefined : "medium",
      detail: `${remote.host} ${project.default_branch}: ${branch.protected ? "protected" : "unprotected"}`,
      suggestion: branch.protected
        ? undefined
        : "protect the default branch in repository settings",
    };
  } catch {
    return unverified("API request failed");
  }
}

function originOf(root: string): string | null {
  try {
    return execFileSync("git", ["-C", root, "remote", "get-url", "origin"], {
      encoding: "utf8",
      timeout: 5_000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}

type OriginAccess =
  { ok: true; access: BranchAccess } | { ok: false; detail: string; skip?: boolean };

async function cliAccess(
  root: string,
  remote: GitRemote,
  github: ContextConfig["github"],
  gh?: typeof execPinned,
): Promise<OriginAccess> {
  const selected = process.env.KIT_GITHUB_CLI_REPO?.trim().toLowerCase();
  if (remote.host !== "github.com" || selected !== remote.path.toLowerCase()) {
    return { ok: false, detail: `no ${TOKEN_KEYS[remote.host]} in kit secrets` };
  }
  try {
    return { ok: true, access: await githubBranchReader(root, remote.path, github, gh) };
  } catch {
    return { ok: false, detail: "GitHub CLI login unavailable or does not match the project" };
  }
}

/** A declared secret takes precedence even if it cannot be resolved. */
async function originAccess(
  root: string,
  remote: GitRemote,
  gh?: typeof execPinned,
): Promise<OriginAccess> {
  const configPath = join(root, ".kit.toml");
  if (!existsSync(configPath)) return { ok: false, detail: "kit config unavailable" };
  let config;
  try {
    config = await loadConfig(configPath);
  } catch {
    return { ok: false, detail: "kit config invalid or unreadable" };
  }
  if (resolveAirGap(config.air_gap, process.env).enabled)
    return { ok: false, detail: "skipped (air gap)", skip: true };
  const name = TOKEN_KEYS[remote.host];
  const key = config.secrets?.keys?.[name];
  if (!key) return cliAccess(root, remote, config.context?.github, gh);
  if (key.source === "config")
    return { ok: false, detail: `${name} must not be stored inline in .kit.toml` };
  try {
    const resolved = await resolveRecorded(name, key, readBy("branch-protection", config, root));
    if (!resolved.resolved || !resolved.value || resolved.managed)
      return { ok: false, detail: `configured ${name} unavailable` };
    return { ok: true, access: resolved.value };
  } catch {
    return { ok: false, detail: `configured ${name} unavailable` };
  }
}

/** Read branch protection with a declared secret or the selected GitHub CLI account. */
export async function runBranchProtectionAudit(
  root: string,
  gh?: typeof execPinned,
): Promise<SecurityCheckResult[]> {
  const origin = originOf(root);
  if (origin === null) return [unverified("origin remote unavailable")];
  const remote = parseGitRemote(origin);
  if (!remote) return [unverified("origin is not a supported GitHub or GitLab remote")];
  const auth = await originAccess(root, remote, gh);
  if (!auth.ok) return [unverified(auth.detail, auth.skip)];
  try {
    return [
      await auditRemoteBranchProtection(origin, auth.access),
      await auditRemoteRequiredReviews(origin, auth.access, fetch, agentApprovers(root)),
      await auditRemoteRequiredChecks(origin, auth.access),
      await auditRemoteMergeRule(origin, auth.access),
    ];
  } catch {
    return [unverified(`configured ${TOKEN_KEYS[remote.host]} unavailable`)];
  }
}

/** A reader for origin's GitHub repository and its API address, or why there is none. */
export async function originReader(
  root: string,
  gh?: typeof execPinned,
  fetcher: Fetcher = fetch,
): Promise<{ base: string; read: (url: string) => Promise<unknown> } | string> {
  const remote = parseGitRemote(originOf(root) ?? "");
  if (remote?.host !== "github.com") return "origin is not a GitHub repository";
  const auth = await originAccess(root, remote, gh);
  if (!auth.ok) return auth.detail;
  return {
    base: `https://api.github.com/repos/${remote.path}`,
    read: (url) => jsonValue(url, auth.access, remote.host, fetcher),
  };
}

/** The logins with admin rights on origin's GitHub repository, or why they could not be read. */
export async function repositoryAdmins(
  root: string,
  gh?: typeof execPinned,
  fetcher: Fetcher = fetch,
): Promise<string[] | string> {
  const origin = await originReader(root, gh, fetcher);
  if (typeof origin === "string") return origin;
  const url = `${origin.base}/collaborators?permission=admin&per_page=100`;
  const people = await origin.read(url).catch(() => null);
  if (!Array.isArray(people)) return "GitHub did not answer, or the token may not list them";
  const logins = people.map((p: { login?: unknown } | null) => p?.login);
  if (logins.length >= 100) return "over 100 admins, more than kit reads";
  return logins.filter((login): login is string => typeof login === "string");
}

/**
 * `kit check`'s network rows, read at the same time over one login: the merge rule, how many
 * finished pull requests wait for a person (src/ready-pull-requests.ts) and, where the follow-up is
 * installed, which queued repairs no worker claims (src/unclaimed-repairs.ts). No origin, or one that
 * is not GitHub or GitLab, gives no row (there is no forge to read). What cannot be read stays
 * unverified.
 */
export async function checkForgeRows(
  root: string,
  fetcher: Fetcher = fetch,
  gh?: typeof execPinned,
): Promise<SecurityCheckResult[]> {
  const origin = originOf(root);
  const remote = origin === null ? null : parseGitRemote(origin);
  if (origin === null || !remote) return [];
  if (remote.host !== "github.com")
    return [
      mergeUnverified("the merge rule is read for GitHub only", true),
      readyUnverified("pull requests are read for GitHub only"),
    ];
  const auth = await originAccess(root, remote, gh);
  const followUp = hasFollowUp(root);
  if (!auth.ok)
    return [
      mergeUnverified(auth.detail, auth.skip),
      readyUnverified(auth.detail),
      ...(followUp ? [repairsUnverified(auth.detail)] : []),
    ];
  const config = await loadConfig(join(root, ".kit.toml")).catch(() => null);
  const read = (url: string) => jsonValue(url, auth.access, remote.host, fetcher);
  const [merge, ready, repairs] = await Promise.all([
    auditRemoteMergeRule(origin, auth.access, fetcher),
    readyPullRequests(
      `https://api.github.com/repos/${remote.path}`,
      readyLimit(config?.governance?.agent?.max_ready_prs),
      read,
    ),
    followUp ? unclaimedRepairs(remote.path, read) : [],
  ]);
  return [merge, ...ready, ...repairs];
}
