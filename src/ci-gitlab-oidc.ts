/**
 * GitLab CI OIDC (`id_tokens`) and static cloud credentials parity (`ci-audit.ts`).
 *
 * Parity with `gha-id-token.ts` and `gha-static-cloud-keys.ts` for `.gitlab-ci.yml`:
 *  - Flags long-lived static AWS/GCP/Azure keys where GitLab supports OIDC (`id_tokens:`).
 *  - Flags `id_tokens:` declared under top-level `default:`, which hands an OIDC JWT to every
 *    job in the pipeline instead of scoping it to the specific deploy/publish job.
 *
 * Deterministic, line-scan, no YAML dependency, no network. Pure.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { collectSourceEvidence, reportedSourcePosition } from "./reported-source-evidence.js";

const STATIC_CLOUD_RULE = {
  id: "CWE-798",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/798.html",
  title: "Use of Hard-coded Credentials",
};

const WIDE_OIDC_RULE = {
  id: "CWE-250",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/250.html",
  title: "Execution with Unnecessary Privileges",
};

interface StaticCloudShape {
  provider: string;
  re: RegExp;
  hint: string;
}

const STATIC_CLOUD_SHAPES: readonly StaticCloudShape[] = [
  {
    provider: "AWS",
    re: /\bAWS_SECRET_ACCESS_KEY\b/,
    hint: "use GitLab OIDC (`id_tokens:` + `aws sts assume-role-with-web-identity`) instead of static AWS keys",
  },
  {
    provider: "GCP",
    re: /\bGOOGLE_APPLICATION_CREDENTIALS\b/,
    hint: "use GitLab OIDC (`id_tokens:` + Workload Identity Federation) instead of a static service-account key",
  },
  {
    provider: "Azure",
    re: /\b(?:ARM_CLIENT_SECRET|AZURE_CREDENTIALS)\b/,
    hint: "use GitLab OIDC (`id_tokens:` + federated identity credentials) instead of a static client secret",
  },
];

function stripComment(line: string): string {
  return line.replace(/(^|\s)#.*$/, "");
}

function findDefaultIdTokensLine(lines: readonly string[]): number | null {
  let inDefault = false;
  for (let i = 0; i < lines.length; i++) {
    const clean = stripComment(lines[i]!);
    const trimmed = clean.trim();
    if (!trimmed) continue;
    const indent = clean.length - clean.trimStart().length;
    if (indent === 0) {
      inDefault = /^default\s*:/.test(trimmed);
      continue;
    }
    if (inDefault && /^id_tokens\s*:/.test(trimmed)) return i + 1;
  }
  return null;
}

/** Audit `.gitlab-ci.yml` for static cloud keys and pipeline-wide `default: id_tokens:`. Pure. */
export function auditGitLabOidc(content: string, file: string): SecurityCheckResult[] {
  if (!file.endsWith(".gitlab-ci.yml")) return [];
  const lines = content.replace(/\r?\n/g, "\n").split("\n");
  const out: SecurityCheckResult[] = [];

  for (const shape of STATIC_CLOUD_SHAPES) {
    const hitLines: number[] = [];
    for (let i = 0; i < lines.length; i++) {
      if (shape.re.test(stripComment(lines[i]!))) hitLines.push(i + 1);
    }
    if (hitLines.length === 0) continue;
    const evidence = collectSourceEvidence(
      hitLines.map((line) => reportedSourcePosition(file, line, "gitlab-static-cloud-key")),
    );
    out.push({
      category: "supply-chain",
      name: `static ${shape.provider} credentials in ${file}`,
      status: "warn",
      severity: "medium",
      detail: `${file}:${hitLines[0]}: references long-lived static ${shape.provider} credentials where GitLab supports short-lived OIDC tokens`,
      suggestion: shape.hint,
      rule: STATIC_CLOUD_RULE,
      findingSources: [{ severity: "medium", evidence }],
    });
  }

  const defaultLine = findDefaultIdTokensLine(lines);
  if (defaultLine !== null) {
    const evidence = collectSourceEvidence([
      reportedSourcePosition(file, defaultLine, "gitlab-default-id-tokens"),
    ]);
    out.push({
      category: "exposure",
      name: `pipeline-wide id_tokens under default: (${file})`,
      status: "warn",
      severity: "medium",
      detail: `${file}:${defaultLine}: declares id_tokens under default:, granting OIDC JWTs to every job in the pipeline`,
      suggestion: "move id_tokens: onto only the specific job(s) that assume a cloud role",
      rule: WIDE_OIDC_RULE,
      findingSources: [{ severity: "medium", evidence }],
    });
  }

  return out;
}
