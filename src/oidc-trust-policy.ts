/**
 * Static OIDC trust-policy check for Terraform (`.tf`) and CloudFormation (`.yml`/`.yaml`/`.json`).
 *
 * When an AWS IAM role trusts GitHub Actions (`token.actions.githubusercontent.com`) or GitLab
 * (`gitlab.com`) via `sts:AssumeRoleWithWebIdentity`, omitting the `:sub` condition — or setting
 * `:sub` to a wildcard across all repos (`repo:*`, `repo:org/*`, `project_path:*`, `*`) — lets
 * unintended repositories or forks assume the cloud role.
 *
 * Deterministic, read-only, no IaC parser dependency, no network.
 */
import { readdirSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { collectSourceEvidence, reportedSourcePosition } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const MAX_FILES = 500;
const MAX_BYTES = 512 * 1024;
const IAC_EXTS = new Set([".tf", ".yml", ".yaml", ".json"]);
const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".kit",
  ".github",
  "vendor",
  "target",
]);

const OIDC_RULE = {
  id: "CWE-287",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/287.html",
  title: "Improper Authentication",
};

interface OidcProvider {
  name: string;
  hostToken: string;
  subKeyToken: string;
  broadSubPatterns: readonly RegExp[];
}

const OIDC_PROVIDERS: readonly OidcProvider[] = [
  {
    name: "GitHub Actions",
    hostToken: "token.actions.githubusercontent.com",
    subKeyToken: "token.actions.githubusercontent.com:sub",
    broadSubPatterns: [
      /["'](?:\*|repo:\*(?::\*)?|repo:[A-Za-z0-9_.-]+\/\*(?::\*)?)["']/i,
      /:\s*(?:\*|repo:\*(?::\*)?|repo:[A-Za-z0-9_.-]+\/\*(?::\*)?)\s*(?:#.*)?$/i,
    ],
  },
  {
    name: "GitLab CI",
    hostToken: "gitlab.com",
    subKeyToken: "gitlab.com:sub",
    broadSubPatterns: [
      /["'](?:\*|project_path:\*(?::\*)?|project_path:[A-Za-z0-9_.-]+\/\*(?::\*)?)["']/i,
      /:\s*(?:\*|project_path:\*(?::\*)?|project_path:[A-Za-z0-9_.-]+\/\*(?::\*)?)\s*(?:#.*)?$/i,
    ],
  },
];

function containsToken(text: string, token: string): boolean {
  return text.toLowerCase().includes(token);
}

function firstTokenLine(lines: readonly string[], token: string): number {
  const idx = lines.findIndex((line) => containsToken(line, token));
  return idx >= 0 ? idx + 1 : 1;
}

function findBroadSubLine(lines: readonly string[], provider: OidcProvider): number | null {
  for (let i = 0; i < lines.length; i++) {
    if (!containsToken(lines[i]!, provider.subKeyToken)) continue;
    const window = lines.slice(i, Math.min(lines.length, i + 6));
    for (let j = 0; j < window.length; j++) {
      if (provider.broadSubPatterns.some((re) => re.test(window[j]!))) return i + j + 1;
    }
  }
  return null;
}

/** Audit one Terraform or CloudFormation file for unscoped OIDC `AssumeRoleWithWebIdentity` trust. Pure. */
export function auditOidcTrustPolicy(content: string, file: string): SecurityCheckResult[] {
  if (!/AssumeRoleWithWebIdentity/i.test(content)) return [];
  const lines = content.replace(/\r?\n/g, "\n").split("\n");
  const out: SecurityCheckResult[] = [];

  for (const provider of OIDC_PROVIDERS) {
    if (!containsToken(content, provider.hostToken)) continue;
    const hasSub = containsToken(content, provider.subKeyToken);
    if (!hasSub) {
      const line = firstTokenLine(lines, provider.hostToken);
      const evidence = collectSourceEvidence([
        reportedSourcePosition(file, line, "oidc-trust-missing-sub"),
      ]);
      out.push({
        category: "exposure",
        name: `unscoped ${provider.name} OIDC trust policy (${file})`,
        status: "warn",
        severity: "high",
        detail: `${file}:${line}: AssumeRoleWithWebIdentity trusts ${provider.name} without a :sub claim constraint — any repository/project on that forge can assume the role`,
        suggestion:
          "add a StringEquals/StringLike condition constraining the :sub claim to the exact repository and branch or environment",
        rule: OIDC_RULE,
        findingSources: [{ severity: "high", evidence }],
      });
      continue;
    }
    const broadLine = findBroadSubLine(lines, provider);
    if (broadLine !== null) {
      const evidence = collectSourceEvidence([
        reportedSourcePosition(file, broadLine, "oidc-trust-wildcard-sub"),
      ]);
      out.push({
        category: "exposure",
        name: `overly broad ${provider.name} OIDC :sub wildcard (${file})`,
        status: "warn",
        severity: "high",
        detail: `${file}:${broadLine}: OIDC :sub trust condition uses a repository-wide or org-wide wildcard`,
        suggestion:
          "scope :sub to a specific repository and ref/environment (e.g. repo:org/repo:ref:refs/heads/main)",
        rule: OIDC_RULE,
        findingSources: [{ severity: "high", evidence }],
      });
    }
  }
  return out;
}

function isCandidateIacFile(name: string): boolean {
  if (name === "package-lock.json" || name === "package.json") return false;
  return IAC_EXTS.has(extname(name).toLowerCase());
}

function scanDirEntries(dir: string, stack: string[], out: string[]): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (out.length >= MAX_FILES) return;
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) stack.push(join(dir, entry.name));
      continue;
    }
    if (entry.isFile() && isCandidateIacFile(entry.name)) out.push(join(dir, entry.name));
  }
}

function collectIacFiles(root: string): string[] {
  const out: string[] = [];
  const stack = [root];
  while (stack.length > 0 && out.length < MAX_FILES) {
    scanDirEntries(stack.pop()!, stack, out);
  }
  return out.sort();
}

/** Audit Terraform and CloudFormation files under `cwd` for unscoped OIDC trust policies. Read-only. */
export function runOidcTrustAudit(cwd: string): SecurityCheckResult[] {
  const root = resolve(cwd);
  const out: SecurityCheckResult[] = [];
  for (const full of collectIacFiles(root)) {
    const bytes = readRegularFileBytesIfPresent(full, MAX_BYTES);
    if (!bytes) continue;
    const text = bytes.toString("utf8");
    if (!text.includes("AssumeRoleWithWebIdentity")) continue;
    const rel = relative(root, full).replaceAll("\\", "/");
    out.push(...auditOidcTrustPolicy(text, rel));
  }
  return out;
}
