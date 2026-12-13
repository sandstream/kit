/**
 * What the registry triages written in TypeScript share (`kit triage gem|cargo|go`): the OSV
 * lookup, the advisory lines, the cooling period with the project's limit, and the verdict.
 *
 * One rule runs through all of it: a probe that could not run prints `~ NOT CHECKED` with the
 * reason. It is never left out, because a missing line reads as a clean one.
 */
import {
  coolingCheck,
  enforceFrom,
  firstFixed,
  limitFrom,
  supplyChainConfig,
  triple,
  type AirGapView,
  type CoolingDeps,
  type CoolingResult,
  type OsvLookup,
  type OsvVuln,
} from "./triage-cooling.js";

export interface ReleaseTriageResult {
  passed: boolean;
  output: string;
}

type Osv = OsvLookup | { skipped: string };

/** A registry- or advisory-supplied string made safe to print on one line. */
export function plain(value: string): string {
  return value.replace(/[^\x20-\x7e]/g, "?").slice(0, 80);
}

/** A triage that stops at one critical line. */
export function failed(line: string): ReleaseTriageResult {
  return { passed: false, output: `${line}\n\nTRIAGE FAILED` };
}

/**
 * The registry base to query: the mirror `envName` names, else the public one. Null under air-gap
 * with no mirror, where nothing may be queried.
 */
export function registryBase(
  deps: CoolingDeps,
  air: Pick<AirGapView, "enabled">,
  envName: string,
  publicBase: string,
): string | null {
  const mirror = deps.env[envName]?.trim();
  if (air.enabled && !mirror) return null;
  return (mirror || publicBase).replace(/\/+$/, "");
}

function osvBase(deps: CoolingDeps, airGap: boolean): string | null {
  return registryBase(deps, { enabled: airGap }, "KIT_OSV_API", "https://api.osv.dev");
}

/** An OSV lookup for one ecosystem, or the reason advisories must not be queried (air-gap). */
export function osvLookup(deps: CoolingDeps, airGap: boolean, ecosystem: string): Osv {
  const base = osvBase(deps, airGap);
  if (!base) return { skipped: "air-gap is on and no KIT_OSV_API mirror is named" };
  return async (pkg, version) => {
    const body = { package: { name: pkg, ecosystem }, version };
    const answer = (await deps.postJson(`${base}/v1/query`, body)) as { vulns?: OsvVuln[] } | null;
    if (!answer || typeof answer !== "object") return null;
    return Array.isArray(answer.vulns) ? answer.vulns.filter((v) => typeof v?.id === "string") : [];
  };
}

/**
 * One known vulnerability with the first version that fixes it, by the rule the cooling waiver
 * uses (`firstFixed`), or the note that none is listed (also when `version` is not a stable triple).
 */
function vulnEntry(vuln: OsvVuln, name: string, version: string): string {
  const current = triple(version);
  const fixed = current ? firstFixed(vuln, name, current) : null;
  return `${plain(vuln.id)} ${fixed ? `fixed in ${fixed.join(".")}` : "no fixed version listed"}`;
}

/**
 * Advisory lines for gem, cargo and go: a MAL- record is a malicious package; any other record is
 * a known vulnerability, named with its first fixed version. npm and pip do not call this: their
 * triage reports advisories itself, so a call here would print each one twice.
 */
export async function advisoryLines(osv: Osv, name: string, version: string): Promise<string[]> {
  if (typeof osv !== "function") return [`  ~ NOT CHECKED: advisories -- ${osv.skipped}`];
  const vulns = await osv(name, version);
  if (vulns === null) return ["  ~ NOT CHECKED: advisories -- OSV could not be queried"];
  const malicious = vulns.filter((v) => v.id.startsWith("MAL-")).map((v) => plain(v.id));
  const other = vulns.filter((v) => !v.id.startsWith("MAL-"));
  const lines: string[] = [];
  if (malicious.length)
    lines.push(`  x CRITICAL: malicious package: ${malicious.join(", ")} (OSV)`);
  if (other.length) {
    const entries = other.map((v) => vulnEntry(v, name, version)).join("; ");
    lines.push(`  ! WARNING: known vulnerabilities in ${plain(version)} (OSV): ${entries}`);
  }
  return lines;
}

/** Malicious-package records OSV holds for a name, any version; [] when none or not asked. */
export async function maliciousByName(
  deps: CoolingDeps,
  airGap: boolean,
  ecosystem: string,
  name: string,
): Promise<string[]> {
  const base = osvBase(deps, airGap);
  if (!base) return [];
  const answer = (await deps.postJson(`${base}/v1/query`, {
    package: { name, ecosystem },
  })) as { vulns?: OsvVuln[] } | null;
  const ids = (answer?.vulns ?? []).map((v) => v?.id).filter((id) => id?.startsWith("MAL-"));
  return ids.length
    ? [`  x CRITICAL: malicious package: ${ids.map((id) => plain(id)).join(", ")} (OSV)`]
    : [];
}

export interface ReleaseCooling {
  pkg: string;
  version: string;
  versions: string[];
  times: Record<string, string>;
  osv: Osv;
  /** The version in use now: the lockfile's pin, or a published version an installed copy has. */
  current?: string;
  /** Where `current` came from, printed on the cooling line. */
  currentFrom?: string;
  /** True when `current` came from an installed copy: it feeds the waiver only. */
  currentInstalled?: boolean;
  /** Why no current version is known, naming the sources checked. */
  currentNote?: string;
  /** How the suggested older version is spelled; see `CoolingInput.pin`. */
  pin?: "@" | "==" | "@v";
}

/** The project's cooling limit in days: `[supply_chain]`, then the environment, as `releaseCooling` reads it. */
export async function coolingLimit(cwd: string, deps: CoolingDeps): Promise<number> {
  return limitFrom(await supplyChainConfig(cwd), deps.env);
}

/** The cooling check with the limit and enforcement npm and pip use: `[supply_chain]`, then the environment. */
export async function releaseCooling(
  cwd: string,
  deps: CoolingDeps,
  release: ReleaseCooling,
): Promise<CoolingResult> {
  const cfg = await supplyChainConfig(cwd);
  return coolingCheck({
    ...release,
    limitDays: limitFrom(cfg, deps.env),
    enforce: enforceFrom(cfg, deps.env),
    now: deps.now(),
  });
}

/**
 * The report and its verdict. `Critical issues` counts every CRITICAL printed, the cooling hold
 * included, as npm and pip do (`withCoolingLines`). The verdict still keeps the hold apart: a hold
 * alone is `TRIAGE HELD`, not `TRIAGE FAILED`, because the release may pass once it is old enough.
 */
export function releaseVerdict(lines: string[], cooling: CoolingResult): ReleaseTriageResult {
  const isCritical = (l: string) => l.includes(" x CRITICAL:");
  const critical = lines.filter(isCritical).length;
  const failing = lines.filter((l) => isCritical(l) && !cooling.lines.includes(l)).length;
  const warnings = lines.filter((l) => l.includes(" ! WARNING:")).length;
  const passed = failing === 0 && !cooling.held;
  const verdict =
    failing > 0 ? "TRIAGE FAILED" : cooling.held ? "TRIAGE HELD: cooling period" : "TRIAGE PASSED";
  const summary = `Critical issues: ${critical}\nWarnings: ${warnings}\n${verdict}`;
  return { passed, output: `${lines.join("\n")}\n\n${summary}` };
}
