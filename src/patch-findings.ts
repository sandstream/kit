import type { SecurityCheckResult } from "./security-types.js";
import type { FindingSource } from "./reported-source-evidence.js";

export interface PatchFinding {
  name: string;
  version: string;
  ecosystem: string;
  risk: "malware" | "review";
  advisory: string;
}

// These scanners can report a real vulnerability without a package label.
const PACKAGE_SCAN =
  /^(?:osv-scanner|global npm packages|pip-audit|npm audit|grype|trivy (?:container scan|fs)|guarddog|socket scan|bumblebee)(?: |$)/;
const ADVISORY =
  /^(?:CVE|GHSA|MAL|GO|PYSEC|RUSTSEC|OSV|BIT|DSA|DLA|USN|RHSA|ALAS|SNYK|npm-audit)-[a-z0-9][a-z0-9_.:+-]{0,88}$/i;

function label(text: string | undefined, allowed: RegExp): string {
  return text && allowed.test(text) ? text : "?";
}

function identity(pkg?: Partial<FindingSource["package"]>) {
  return {
    name: label(pkg?.name, /^[@\w.:/~+-]{1,214}$/),
    version: label(pkg?.version, /^[\w.:+~-]{1,96}$/),
    ecosystem: label(pkg?.ecosystem, /^[\w.:+-]{1,64}$/),
  };
}

function advisoryIds({ evidence }: FindingSource): string[] {
  const sources = [...(evidence.reported ?? [])];
  if (evidence.status === "located") sources.push(...evidence.locations);
  return sources.flatMap(({ pattern }) => (pattern && ADVISORY.test(pattern) ? [pattern] : []));
}

function actionablePackage(row: SecurityCheckResult) {
  return (
    (row.category === "supply-chain" || row.category === "dependency") &&
    (row.status === "warn" || row.status === "fail") &&
    (!row.didNotRun || row.hasFindings) &&
    !/^license check(?: |$)/.test(row.name)
  );
}

/** Scanner evidence identifies candidates for review. It cannot prove a package ran. */
export function patchFindings(rows: SecurityCheckResult[]): PatchFinding[] {
  const findings = new Map<string, PatchFinding>();
  function add(pkg: ReturnType<typeof identity>, advisory = "?") {
    const risk = /^MAL-/i.test(advisory) ? "malware" : "review";
    findings.set(JSON.stringify([pkg, advisory]), { ...pkg, advisory, risk });
  }

  for (const row of rows) {
    if (!actionablePackage(row)) continue;
    const scanner = PACKAGE_SCAN.test(row.name);
    const represented = collectSources(row, scanner, add);
    // A row can list more packages than it has advisory associations for.
    for (const { name, version } of row.affected ?? []) {
      const pkg = identity({ name, version });
      if (!represented.has(JSON.stringify([pkg.name, pkg.version]))) add(pkg);
    }
    if (!represented.size && !row.affected?.length && scanner && row.hasFindings) add(identity());
  }
  return [...findings.values()];
}

function collectSources(
  row: SecurityCheckResult,
  scanner: boolean,
  add: (pkg: ReturnType<typeof identity>, advisory?: string) => void,
) {
  const represented = new Set<string>();
  for (const source of row.findingSources ?? []) {
    const ids = advisoryIds(source);
    if (!source.package && !ids.length && !scanner) continue;
    const pkg = identity(source.package);
    if (ids.length) {
      for (const id of ids) add(pkg, id);
    } else add(pkg);
    represented.add(JSON.stringify([pkg.name, pkg.version]));
  }
  return represented;
}
