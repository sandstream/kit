import { existsSync } from "node:fs";
import { join } from "node:path";
import { localAirGapRefusal, type AirGapRefusal } from "./airgap/local-posture.js";
import { npmAuditLockfile, runNpmAudit } from "./npm-audit-scope.js";
import type { NpmPrescanCoverageWitness } from "./security-prescan-coverage-io.js";
import type { PrescanFinding } from "./security-prescan.js";

type AuditResult = Awaited<ReturnType<typeof runNpmAudit>>;
type NpmPrescan = { rows: PrescanFinding[]; witness?: NpmPrescanCoverageWitness };
type NpmFinding = Omit<PrescanFinding, "repo" | "timestamp">;

function auditFinding(report: AuditResult["report"]): NpmFinding[] {
  const { high, critical } = report.metadata.vulnerabilities;
  if (high + critical === 0) return [];
  const top = Object.values(report.vulnerabilities)
    .filter(({ severity }) => severity === "high" || severity === "critical")
    .slice(0, 3)
    .map(({ name }) => name);
  return [
    {
      category: "npm-audit",
      severity: critical > 0 ? "critical" : "high",
      detail: `${critical} critical + ${high} high vulnerabilities (top: ${top.join(", ")})`,
      remediation: "review individual npm audit findings",
    },
  ];
}

function auditRows({ report, gap }: AuditResult): NpmFinding[] {
  const findings = auditFinding(report);
  if (gap) {
    findings.push({
      category: "npm-audit-error",
      severity: "medium",
      detail: gap.reason,
      remediation: "rerun the dependency audit",
      evidenceStatus: gap.status,
      ...(gap.didNotStart && { didNotRun: gap.didNotStart }),
    });
  }
  return findings;
}

function attachRepo(repo: string, rows: NpmFinding[]): PrescanFinding[] {
  return rows.map((row) => ({ ...row, repo, timestamp: new Date().toISOString() }));
}

export async function checkNpmAudit(
  repo: string,
  inheritedRefusal?: AirGapRefusal,
): Promise<NpmPrescan> {
  if (!existsSync(join(repo, "package.json"))) return { rows: [] };
  if (!npmAuditLockfile(repo)) {
    return {
      rows: attachRepo(repo, [
        {
          category: "npm-audit-skipped",
          severity: "info",
          detail: "no package-lock.json or npm-shrinkwrap.json. Skipping npm audit.",
          remediation: "run: npm install to generate lockfile",
        },
      ]),
    };
  }
  const refusal = inheritedRefusal ?? localAirGapRefusal(repo);
  if (refusal) {
    return {
      rows: attachRepo(repo, [
        {
          category: "npm-audit-skipped",
          severity: "info",
          detail: refusal,
          evidenceStatus: "unavailable",
          didNotRun: true,
        },
      ]),
    };
  }

  const result = await runNpmAudit(repo, 120_000);
  const rows = attachRepo(repo, auditRows(result));
  return result.lockfile ? { rows, witness: { repo, lockfile: result.lockfile } } : { rows };
}
