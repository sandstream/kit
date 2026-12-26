/**
 * The first release that fixes a known-exploited finding, for `kit scan`.
 *
 * A finding in CISA KEV said "exploited in the wild" and left the person to look up which version
 * ends it, and whether the 14-day cooling period would hold that version back (kit-research
 * `nadella-fire-physics-vs-kit`, B339). OSV answers the first; the second follows from it, because
 * `kit triage` waives the cooling period for exactly that release (`src/triage-cooling.ts`).
 *
 * Asked: OSV's `/v1/query`, one package and version at a time, for KEV findings only, or the
 * `KIT_OSV_API` mirror. It sends a package name and version, as the scan's own OSV lookup does.
 * Under air gap without a mirror nothing is asked. A finding whose package, version or fix kit does
 * not know says so; it never guesses a version. This adds a line and changes no verdict.
 */
import { firstFixedAbove, triple, type OsvVuln, type Triple } from "./osv-first-fixed.js";
import type { MergedFinding } from "./scanners.js";

type Pkg = { ecosystem: string; name: string; version: string };
type Vuln = OsvVuln & { aliases?: unknown };

export interface FirstFixDeps {
  /** POST a JSON body and read a JSON answer, or null on any failure. */
  postJson: (url: string, body: unknown) => Promise<unknown>;
  airGap: boolean;
  env: NodeJS.ProcessEnv;
}

/** Ecosystems where kit's cooling check reads OSV and waives the first fix. */
const COOLED: Readonly<Record<string, string>> = { npm: "npm", PyPI: "pip" };
const MAX_LOOKUPS = 20;

/** The packages a finding names with an ecosystem and a version, each once. */
function packagesOf(finding: MergedFinding): Pkg[] {
  const found = new Map<string, Pkg>();
  for (const { package: p } of finding.findingSources ?? []) {
    if (p?.ecosystem && p.name && p.version)
      found.set(`${p.ecosystem}\0${p.name}\0${p.version}`, {
        ecosystem: p.ecosystem,
        name: p.name,
        version: p.version,
      });
  }
  return [...found.values()];
}

const names = (vuln: Vuln, cve: string): boolean =>
  vuln.id === cve || (Array.isArray(vuln.aliases) && vuln.aliases.includes(cve));

/** The first fix of `cve` above the version in use, or why there is none to name. */
async function lookUp(pkg: Pkg, cve: string, deps: FirstFixDeps): Promise<string | null> {
  const base = (deps.env.KIT_OSV_API?.trim() || "https://api.osv.dev").replace(/\/+$/, "");
  const at = `${pkg.name} ${pkg.version}`;
  const answer = (await deps.postJson(`${base}/v1/query`, {
    package: { name: pkg.name, ecosystem: pkg.ecosystem },
    version: pkg.version,
  })) as { vulns?: Vuln[]; next_page_token?: unknown } | null;
  if (!answer || typeof answer !== "object") return `${at}: OSV did not answer`;
  if (answer.next_page_token) return `${at}: OSV split its answer, so no fixed release is named`;
  const hits = (Array.isArray(answer.vulns) ? answer.vulns : []).filter((v) => names(v, cve));
  // The row can list packages this CVE is not about: another one of them is.
  if (hits.length === 0) return null;
  const current = triple(pkg.version);
  const fixes = current ? hits.map((v) => firstFixedAbove(v, pkg, current)) : [];
  // Two records of one CVE can name different releases: only the higher one ends both.
  const fixed = fixes.includes(null) ? null : fixes.reduce<Triple | null>(higher, null);
  if (!fixed) return `${at}: OSV names no fixed release`;
  const triage = COOLED[pkg.ecosystem];
  const cooling = triage ? `; \`kit triage ${triage}\` waives the cooling period for it` : "";
  return `${at} → ${fixed.join(".")}, the first release that fixes ${cve}${cooling}`;
}

function higher(a: Triple | null, b: Triple | null): Triple | null {
  if (!a || !b) return a ?? b;
  return (b[0] - a[0] || b[1] - a[1] || b[2] - a[2]) > 0 ? b : a;
}

/** `findings` with `firstFixes` on each KEV finding kit can say something about. */
export async function kevFirstFixes(
  findings: MergedFinding[],
  deps: FirstFixDeps,
): Promise<MergedFinding[]> {
  if (deps.airGap && !deps.env.KIT_OSV_API?.trim()) return findings;
  let left = MAX_LOOKUPS;
  return Promise.all(
    findings.map(async (finding) => {
      if (!finding.kev) return finding;
      const asked = packagesOf(finding).slice(0, left);
      left -= asked.length;
      const { cve } = finding.kev;
      const lines = await Promise.all(asked.map((pkg) => lookUp(pkg, cve, deps)));
      const firstFixes = lines.filter((line): line is string => line !== null);
      return firstFixes.length > 0 ? { ...finding, firstFixes } : finding;
    }),
  );
}

/** `kevFirstFixes` over the network, as the cooling check asks OSV. */
export async function withFirstFixes(
  findings: MergedFinding[],
  airGap: boolean,
): Promise<MergedFinding[]> {
  if (!findings.some((f) => f.kev)) return findings;
  const { defaultCoolingDeps } = await import("./triage-cooling.js");
  const { postJson } = defaultCoolingDeps;
  return kevFirstFixes(findings, { postJson, airGap, env: process.env });
}
