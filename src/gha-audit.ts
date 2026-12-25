/**
 * GitHub Actions hardening — static YAML lint (#60).
 *
 * Deterministic, local-first, no network, no YAML dep (line-scan). Flags the two
 * highest-signal CI supply-chain footguns, plus a gate that can skip itself green
 * (src/gha-skip-gate.ts):
 *   - unpinned action refs: `uses: owner/repo@v1` / `@main` instead of a full
 *     commit SHA (tj-actions/changed-files CVE-2025-30066, ~23k repos).
 *   - a package a `run:` step installs or runs by name without an exact version (`npm i ajv`,
 *     `npx x`, `pip install x`, `pipx`, `uvx`, pnpm/yarn/bun) (src/gha-unpinned-install.ts).
 *   - "pwn request": a privileged trigger (`pull_request_target`, `workflow_run`,
 *     `issue_comment`) plus a step that brings pull-request code in (src/gha-pwn.ts).
 *   - `permissions: write-all` at workflow or job level: write to every scope (src/gha-write-all.ts).
 *   - `id-token: write` granted at workflow level, or on a job that never uses it (src/gha-id-token.ts).
 *   - `npm ci` / `npm install` without `--ignore-scripts` in a job that holds a secret or
 *     `id-token: write` (src/gha-install-scripts.ts).
 *   - a long-lived AWS, GCP or Azure key where the provider accepts OIDC (src/gha-static-cloud-keys.ts).
 *   - `copilot-requests: write` or `models: read` granted at workflow level (src/gha-model-spend.ts).
 *   - a `run:` step that sends a secret to a host outside GitHub (src/gha-secret-egress.ts).
 *   - `pull_request_target`, which GitHub blocks in public repositories from 2026-12-02 unless
 *     an Actions event policy allows it.
 *   - text an outsider writes (issue, comment, pull request, discussion, branch name) expanded by
 *     `${{ }}` in `run:`, in an agent step's `env:` or in an agent action's inputs
 *     (src/gha-untrusted-text.ts).
 *   - on a trigger an outsider can start, an agent step with approvals off, and `actions/checkout`
 *     leaving the job token on disk beside an agent; on any other trigger, an agent step with
 *     approvals off that can reach a secret (src/gha-agent-posture.ts).
 *   - a job that runs outside text or code and can write a build cache trusted jobs read
 *     (src/gha-shared-cache.ts).
 *   - a self-hosted runner that runs a pull request's code (src/gha-self-hosted.ts).
 *
 * Every row's detail starts with `file:line` (src/gha-lines.ts); the name keeps only the file,
 * because kit's findings ledger keys a finding by its name.
 *
 * Pure analyzers (text → findings); `runGhaAudit` reads `.github/workflows/*`.
 */
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { resolve, join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { workflowFindingSource } from "./gha-finding-evidence.js";
import { auditSkippableGates } from "./gha-skip-gate.js";
import { auditIdToken } from "./gha-id-token.js";
import { auditInstallScripts } from "./gha-install-scripts.js";
import { auditModelSpend } from "./gha-model-spend.js";
import { auditStaticCloudKeys } from "./gha-static-cloud-keys.js";
import { auditWriteAll } from "./gha-write-all.js";
import { auditSecretsDump } from "./gha-secrets-dump.js";
import { auditSecretEgress } from "./gha-secret-egress.js";
import { auditUntrustedText } from "./gha-untrusted-text.js";
import { auditSelfHosted } from "./gha-self-hosted.js";
import { auditSharedCache } from "./gha-shared-cache.js";
import { auditAgentPosture } from "./gha-agent-posture.js";
import { auditUnpinnedInstalls } from "./gha-unpinned-install.js";
import { auditFrozenLockfile } from "./gha-frozen-lockfile.js";
import { auditLocalCompositeActions } from "./gha-composite-actions.js";
import { PRT_DEFAULT_BLOCK_DATE, pwnRequest, stripComments } from "./gha-pwn.js";
import { at, lineOf } from "./gha-lines.js";
import { workflowTriggerLocations } from "./gha-workflow-triggers.js";

const UNPINNED_RULE = {
  id: "CWE-1357",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/1357.html",
  title: "Reliance on Insufficiently Trustworthy Component",
};
const PWN_RULE = {
  id: "OWASP-A08",
  source: "owasp" as const,
  ref: "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
  title: "Software and Data Integrity Failures",
};

/** A 40-hex commit SHA is the only "pinned" ref. Tags/branches are unpinned. */
function isPinnedSha(ref: string): boolean {
  return /^[0-9a-f]{40}$/i.test(ref);
}

/**
 * The workflow text without the bodies of `|` / `>` block scalars (a `run:` script, a heredoc).
 * Their lines are shell or data, so a `uses:` written there is not a step. Each removed line is
 * left empty, so a match's line is still the file's.
 */
export function withoutBlockScalars(content: string): string {
  const kept: string[] = [];
  let scalarIndent = -1;
  for (const line of content.split(/\r?\n/)) {
    const indent = line.length - line.trimStart().length;
    if (scalarIndent >= 0 && (line.trim() === "" || indent > scalarIndent)) {
      kept.push("");
      continue;
    }
    scalarIndent = /:\s*[|>][-+0-9]*\s*(#.*)?$/.test(line) ? indent : -1;
    kept.push(line);
  }
  return kept.join("\n");
}

/**
 * A `uses:` key: at the start of a line (after an optional list dash) or inside a flow mapping
 * (after `{` or `,`). A `uses:` inside a quoted `run:` value is neither.
 */
const USES_RE =
  /(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)uses:\s*['"]?([A-Za-z0-9._\/-]+)@([^\s'"#,}]+)/gm;

/** One `uses:` step reference: the action, its ref, its line, and whether it is pinned or local. */
export interface ActionUse {
  action: string;
  ref: string;
  line: number;
  pinned: boolean;
  local: boolean;
}

/** Every `uses: <action>@<ref>` step in a workflow text, with its line. Pure. */
export function actionUses(content: string): ActionUse[] {
  const workflow = withoutBlockScalars(content);
  const out: ActionUse[] = [];
  let line = 1;
  let lineEnd = workflow.indexOf("\n");
  for (const m of workflow.matchAll(USES_RE)) {
    while (lineEnd !== -1 && lineEnd < m.index) {
      line++;
      lineEnd = workflow.indexOf("\n", lineEnd + 1);
    }
    const [action, ref] = [m[1], m[2]];
    const local = action.startsWith("./") || action.startsWith("docker://");
    out.push({ action, ref, line, pinned: isPinnedSha(ref), local });
  }
  return out;
}

function unpinnedActions(content: string, file: string): SecurityCheckResult[] {
  const references = new Map<string, { ref: string; lines: number[] }>();
  for (const { action, ref, line, pinned, local } of actionUses(content)) {
    if (local || pinned) continue; // local / docker exempt; pinned to a full SHA = good
    const key = `${action}@${ref}`;
    const existing = references.get(key);
    if (existing) existing.lines.push(line);
    else references.set(key, { ref, lines: [line] });
  }
  return Array.from(references, ([key, { ref, lines }]) => ({
    category: "supply-chain",
    name: `unpinned action ${key} (${file})`,
    status: "warn",
    detail: `${at(file, lines[0])}: pin to a full commit SHA, not @${ref} — a moved tag can ship malicious code (CVE-2025-30066 class)`,
    severity: "medium",
    suggestion: `replace @${ref} with the action's full 40-char commit SHA`,
    rule: UNPINNED_RULE,
    findingSources: [workflowFindingSource(file, "gha-unpinned-action", "medium", lines)],
  }));
}

/** Lint one workflow file's text. Pure. */
export function auditWorkflow(content: string, file: string): SecurityCheckResult[] {
  const out = unpinnedActions(content, file);
  out.push(...auditUnpinnedInstalls(content, file));
  out.push(...auditFrozenLockfile(content, file));
  out.push(...pwnRows(content, file));

  out.push(...auditSkippableGates(content, file));
  out.push(...auditWriteAll(content, file));
  out.push(...auditIdToken(content, file));
  out.push(...auditInstallScripts(content, file));
  out.push(...auditStaticCloudKeys(content, file));
  out.push(...auditModelSpend(content, file));
  out.push(...auditSecretsDump(content, file));
  out.push(...auditSecretEgress(content, file));
  out.push(...auditUntrustedText(content, file));
  out.push(...auditAgentPosture(content, file));
  out.push(...auditSelfHosted(content, file));
  out.push(...auditSharedCache(content, file));
  return out;
}

/** The pwn-request finding and the default-block notice for one workflow. Pure. */
function pwnRows(content: string, file: string): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  const pwn = pwnRequest(content);
  if (pwn) {
    rows.push({
      category: "exposure",
      name: `pwn-request risk (${file})`,
      status: "warn",
      detail: `${at(file, pwn.line)}: ${pwn.trigger} runs with the repository's secrets and write token, and this workflow brings in pull-request code: ${pwn.shapes.join("; ")}`,
      severity: "high",
      suggestion:
        "use pull_request for anything that runs PR code, or keep the PR code as data that no step executes; gate the privileged job on a label or maintainer approval",
      rule: PWN_RULE,
      findingSources: [
        workflowFindingSource(file, "gha-privileged-trigger", "high", pwn.triggerLines),
        workflowFindingSource(file, "gha-pr-code", "high", pwn.codeLines),
      ],
    });
  }
  const targetLines = workflowTriggerLocations(content)
    .filter(({ event }) => event === "pull_request_target")
    .map(({ line }) => line);
  if (targetLines.length) {
    rows.push({
      category: "supply-chain",
      name: `pull_request_target default block (${file})`,
      status: "warn",
      severity: "low",
      detail: `${at(file, prtLine(content))}: GitHub blocks pull_request_target in public repositories from ${PRT_DEFAULT_BLOCK_DATE} unless an Actions event policy allows it for this workflow; kit has not read this repository's visibility or policies`,
      suggestion:
        "switch to pull_request if the workflow needs no secrets; otherwise allow this file in an Actions event policy (Settings → Actions → Policies) after checking it never runs PR code",
      findingSources: [workflowFindingSource(file, "gha-pull-request-target", "low", targetLines)],
    });
  }
  return rows;
}

/** The line of the `pull_request_target` trigger, searched from the `on:` key. */
function prtLine(content: string): number {
  const lines = stripComments(content.replace(/\r\n/g, "\n")).split("\n");
  const on = lineOf(lines, /^(?:on|"on"|'on')\s*:/);
  return lineOf(lines, /\bpull_request_target\b/, Math.max(0, on - 1));
}

/** Audit all workflows under .github/workflows. Read-only. */
export function runGhaAudit(cwd: string): SecurityCheckResult[] {
  const dir = resolve(cwd, ".github", "workflows");
  if (!existsSync(dir)) {
    return [
      {
        category: "supply-chain",
        name: "gha-audit",
        status: "skip",
        detail: "no .github/workflows directory",
      },
    ];
  }
  let files: string[];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
  } catch {
    return [
      {
        category: "supply-chain",
        name: "gha-audit",
        status: "skip",
        detail: "could not read .github/workflows",
      },
    ];
  }
  const out: SecurityCheckResult[] = [];
  const unreadable: string[] = [];
  const workflowTexts: string[] = [];
  for (const f of files) {
    let text: string;
    try {
      text = readFileSync(join(dir, f), "utf8");
    } catch {
      unreadable.push(f); // do NOT silently skip — an unread workflow must not be reported clean
      continue;
    }
    workflowTexts.push(text);
    out.push(...auditWorkflow(text, f));
  }
  const composite = auditLocalCompositeActions(cwd, workflowTexts);
  out.push(...composite.findings);
  if (unreadable.length > 0) {
    // Scanner-health: a workflow we could not read was NOT audited, so we must not emit the
    // blanket "all pinned" pass over it (that would be a false green for a supply-chain scanner).
    out.push({
      category: "supply-chain",
      name: "gha-audit",
      status: "warn",
      severity: "medium",
      detail: `could not read ${unreadable.length} workflow(s): ${unreadable.join(", ")} — not audited`,
    });
  } else if (out.length === 0) {
    out.push({
      category: "supply-chain",
      name: "gha-audit",
      status: "pass",
      detail: `${files.length} workflow(s): all actions and named package installs pinned, no pwn-request, no skippable gate, no write-all, no wide id-token or model-spend permission, no scripted install with credentials, no static cloud key, no secret sent to an outside host, no untrusted text in a shell, github-script or agent, no agent with approvals off or beside a stored token on an outsider-started trigger`,
    });
  }
  return out;
}
