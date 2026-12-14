/**
 * Local GitHub Actions composite actions (`uses: ./…` → `action.yml` / `action.yaml`).
 *
 * `gha-audit` previously skipped every `uses: ./...` step as exempt, so unpinned third-party
 * actions, unpinned installs, non-frozen lockfile installs, secret egress or untrusted `${{ }}`
 * expansions inside `.github/actions/<name>/action.yml` went unaudited.
 *
 * This module extracts local `uses: ./...` references (outside block scalars), resolves each
 * action directory strictly inside the repository root (rejecting `..` escapes), follows nested
 * local composite actions up to a fixed depth with cycle protection, and audits each composite
 * action's steps with exact 1-based line numbers. Read-only, no network, no YAML dependency.
 */
import { existsSync, readFileSync } from "node:fs";
import { posix, relative, resolve, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { actionUses, withoutBlockScalars } from "./gha-audit.js";
import { auditFrozenLockfile } from "./gha-frozen-lockfile.js";
import { auditSecretEgress } from "./gha-secret-egress.js";
import { auditSecretsDump } from "./gha-secrets-dump.js";
import { auditUnpinnedInstalls } from "./gha-unpinned-install.js";
import { auditUntrustedText } from "./gha-untrusted-text.js";
import { at } from "./gha-lines.js";
import {
  collectSourceEvidence,
  reportedFindingLabels,
  reportedSourcePosition,
  validatedFindingLabel,
  type FindingSource,
} from "./reported-source-evidence.js";

const MAX_DEPTH = 5;

const LOCAL_USES_RE = /(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)uses:\s*['"]?(\.\/[^\s'"#,}@]+)['"]?/gm;

const UNPINNED_RULE = {
  id: "CWE-1357",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/1357.html",
  title: "Reliance on Insufficiently Trustworthy Component",
};

/** Normalize a `./...` local action reference into a safe POSIX relative path, or null if invalid. */
function normalizeLocalAction(raw: string): string | null {
  const cleaned = raw.replace(/\\/g, "/").replace(/\/+$/, "");
  if (!cleaned.startsWith("./")) return null;
  const parts = cleaned
    .slice(2)
    .split("/")
    .filter((p) => p !== "" && p !== ".");
  if (parts.length === 0 || parts.some((p) => p === "..")) return null;
  return parts.join("/");
}

/** Every valid local `./…` action directory referenced by `uses:` outside block scalars. Pure. */
export function localActionPaths(content: string): string[] {
  const stripped = withoutBlockScalars(content);
  const seen = new Set<string>();
  for (const m of stripped.matchAll(LOCAL_USES_RE)) {
    const rel = normalizeLocalAction(m[1] ?? "");
    if (rel) seen.add(rel);
  }
  return [...seen];
}

/** True when an action manifest declares `runs:` with `using: composite`. Pure. */
export function isCompositeAction(content: string): boolean {
  const stripped = withoutBlockScalars(content);
  return /^\s+using:\s*['"]?composite['"]?\s*(#.*)?$/m.test(stripped);
}

/**
 * Rewrite a composite `action.yml` into a synthetic workflow with identical 1-based line numbers
 * so existing step-level GHA rules (`auditUnpinnedInstalls`, `auditFrozenLockfile`,
 * `auditUntrustedText`, `auditSecretsDump`, `auditSecretEgress`) inspect its `steps:` without
 * duplicating YAML/shell parsing. Pure.
 */
export function compositeAsWorkflow(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  let inRuns = false;
  let runsIndent = -1;
  let inSteps = false;
  let stepsIndent = -1;
  const out: string[] = [];

  for (const line of lines) {
    const trimmed = line.trimStart();
    const indent = line.length - trimmed.length;
    if (trimmed === "" || trimmed.startsWith("#")) {
      out.push(line);
      continue;
    }
    if (!inRuns && /^runs:\s*(#.*)?$/.test(trimmed)) {
      inRuns = true;
      runsIndent = indent;
      out.push(`${" ".repeat(indent)}jobs:`);
      continue;
    }
    if (inRuns && indent <= runsIndent) {
      inRuns = false;
      inSteps = false;
    }
    if (inRuns) {
      if (!inSteps && /^using:\s*['"]?composite['"]?\s*(#.*)?$/.test(trimmed)) {
        out.push(`${" ".repeat(indent)}composite:`);
        continue;
      }
      if (!inSteps && /^steps:\s*(#.*)?$/.test(trimmed)) {
        inSteps = true;
        stepsIndent = indent;
        out.push(`  ${line}`);
        continue;
      }
      if (inSteps) {
        if (indent <= stepsIndent) {
          inSteps = false;
          out.push(line);
        } else {
          out.push(`  ${line}`);
        }
        continue;
      }
    }
    out.push(line);
  }
  return out.join("\n");
}

function actionFindingSource(
  relFile: string,
  pattern: string,
  lines: readonly number[],
): FindingSource {
  const safePath = validatedFindingLabel(relFile.replaceAll("\\", posix.sep));
  const reported = reportedFindingLabels(safePath, pattern);
  if (!safePath) return { severity: "medium", evidence: { ...reported, status: "invalid" } };
  if (!lines.length) return { severity: "medium", evidence: reported };
  const evidence = collectSourceEvidence(
    lines.map((line) => reportedSourcePosition(safePath, line, pattern)),
  );
  return {
    severity: "medium",
    evidence: evidence.status === "located" ? evidence : { ...reported, status: "invalid" },
  };
}

function unpinnedCompositeActions(content: string, relFile: string): SecurityCheckResult[] {
  const refs = new Map<string, { ref: string; lines: number[] }>();
  for (const { action, ref, line, pinned, local } of actionUses(content)) {
    if (local || pinned) continue;
    const key = `${action}@${ref}`;
    const existing = refs.get(key);
    if (existing) existing.lines.push(line);
    else refs.set(key, { ref, lines: [line] });
  }
  return Array.from(refs, ([key, { ref, lines }]) => ({
    category: "supply-chain",
    name: `unpinned action ${key} (${relFile})`,
    status: "warn",
    detail: `${at(relFile, lines[0])}: pin to a full commit SHA, not @${ref} — a moved tag can ship malicious code (CVE-2025-30066 class)`,
    severity: "medium",
    suggestion: `replace @${ref} with the action's full 40-char commit SHA`,
    rule: UNPINNED_RULE,
    findingSources: [actionFindingSource(relFile, "gha-unpinned-action", lines)],
  }));
}

/** Audit a single composite action's YAML text. Pure. */
export function auditCompositeAction(content: string, relFile: string): SecurityCheckResult[] {
  if (!isCompositeAction(content)) return [];
  const synthetic = compositeAsWorkflow(content);
  const out = unpinnedCompositeActions(content, relFile);
  out.push(...auditUnpinnedInstalls(synthetic, relFile));
  out.push(...auditFrozenLockfile(synthetic, relFile));
  out.push(...auditSecretsDump(synthetic, relFile));
  out.push(...auditSecretEgress(synthetic, relFile));
  out.push(...auditUntrustedText(synthetic, relFile));
  return out;
}

function insideRepo(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel !== "" && !rel.startsWith("..") && !rel.startsWith(sep);
}

function findActionManifest(actionDir: string): string | null {
  for (const name of ["action.yml", "action.yaml"]) {
    const candidate = resolve(actionDir, name);
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

function enqueueChildren(
  text: string,
  depth: number,
  visited: Set<string>,
  queue: { relDir: string; depth: number }[],
): void {
  if (depth >= MAX_DEPTH) return;
  for (const childDir of localActionPaths(text)) {
    if (visited.has(childDir)) continue;
    visited.add(childDir);
    queue.push({ relDir: childDir, depth: depth + 1 });
  }
}

/**
 * Follow local `./…` composite actions referenced by `workflowTexts` (and transitively by
 * composite actions themselves, up to MAX_DEPTH). Read-only.
 */
export function auditLocalCompositeActions(
  cwd: string,
  workflowTexts: readonly string[],
): { findings: SecurityCheckResult[]; auditedCount: number } {
  const root = resolve(cwd);
  const visited = new Set<string>();
  const queue: { relDir: string; depth: number }[] = [];
  for (const text of workflowTexts) enqueueChildren(text, 0, visited, queue);

  const findings: SecurityCheckResult[] = [];
  let auditedCount = 0;

  while (queue.length > 0) {
    const { relDir, depth } = queue.shift()!;
    const absDir = resolve(root, relDir);
    if (!insideRepo(root, absDir)) continue;
    const manifest = findActionManifest(absDir);
    if (!manifest || !insideRepo(root, manifest)) {
      findings.push({
        category: "supply-chain",
        name: `local composite action (${relDir})`,
        status: "warn",
        severity: "medium",
        detail: `${relDir}: referenced by workflow uses:, but no action.yml or action.yaml was found — not audited`,
      });
      continue;
    }
    let text: string;
    try {
      text = readFileSync(manifest, "utf8");
    } catch {
      findings.push({
        category: "supply-chain",
        name: `local composite action (${relDir})`,
        status: "warn",
        severity: "medium",
        detail: `${relDir}: could not read ${relative(root, manifest).replaceAll("\\", "/")} — not audited`,
      });
      continue;
    }
    if (!isCompositeAction(text)) continue;
    const relFile = relative(root, manifest).replaceAll("\\", "/");
    auditedCount++;
    findings.push(...auditCompositeAction(text, relFile));
    enqueueChildren(text, depth, visited, queue);
  }
  return { findings, auditedCount };
}
