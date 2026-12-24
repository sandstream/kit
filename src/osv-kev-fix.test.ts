/** The first fixing release on a known-exploited finding of `kit scan` (kit-research B339). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { kevFirstFixes, type FirstFixDeps } from "./osv-kev-fix.js";
import type { MergedFinding } from "./scanners.js";

const CVE = "CVE-2026-0001";
type Pkg = { ecosystem: string; name: string; version?: string };
const finding = (packages: Pkg[], kev = true): MergedFinding =>
  ({
    category: "supply-chain",
    name: "osv",
    status: "warn",
    detail: CVE,
    scanners: ["osv-scanner"],
    findingSources: packages.map((pkg) => ({ package: pkg, evidence: { status: "unlocated" } })),
    ...(kev ? { kev: { cve: CVE, dateAdded: "2026-12-01", ransomware: false } } : {}),
  }) as unknown as MergedFinding;
const vuln = (
  id: string,
  name: string,
  fixed: string | null,
  aliases = [CVE],
  type = "SEMVER",
) => ({
  id,
  aliases,
  affected: [
    {
      package: { name },
      ranges: [{ type, events: [{ introduced: "0" }, ...(fixed ? [{ fixed }] : [])] }],
    },
  ],
});
function deps(vulns: unknown, over: Partial<FirstFixDeps> = {}) {
  const asked: [string, unknown][] = [];
  const postJson = async (url: string, body: unknown) => {
    asked.push([url, body]);
    return vulns === null ? null : { vulns };
  };
  return { asked, postJson, airGap: false, env: {}, ...over };
}
const npm = { ecosystem: "npm", name: "left", version: "1.0.0" };
const fixes = async (f: MergedFinding, d: FirstFixDeps) =>
  (await kevFirstFixes([f], d))[0]!.firstFixes;

describe("the first fix of a KEV finding", () => {
  it("names the release and says kit's cooling period does not hold it back", async () => {
    const d = deps([vuln("GHSA-a", "left", "1.0.3"), vuln("GHSA-b", "left", "9.9.9", [])]);
    assert.deepEqual(await fixes(finding([npm, npm]), d), [
      `left 1.0.0 → 1.0.3, the first release that fixes ${CVE}; \`kit triage npm\` waives the cooling period for it`,
    ]);
    assert.deepEqual(d.asked, [
      [
        "https://api.osv.dev/v1/query",
        { package: { name: "left", ecosystem: "npm" }, version: "1.0.0" },
      ],
    ]);
  });

  it("reads PyPI's ranges, and claims no waiver where kit has not checked one", async () => {
    const py = { ecosystem: "PyPI", name: "Left.Pkg", version: "1.0.0" };
    const pip = await fixes(
      finding([py]),
      deps([vuln("P", "left-pkg", "1.1.0", [CVE], "ECOSYSTEM")]),
    );
    assert.match(pip?.[0] ?? "", /→ 1\.1\.0, .*`kit triage pip` waives/);
    const maven = { ...npm, ecosystem: "Maven" };
    const other = await fixes(finding([maven]), deps([vuln("G", "left", "1.0.3")]));
    assert.match(other?.[0] ?? "", /→ 1\.0\.3, the first release that fixes CVE-2026-0001$/);
  });

  it("takes the higher release when two records of the CVE differ", async () => {
    const d = deps([vuln("GHSA-a", "left", "1.0.3"), vuln("GHSA-b", "left", "1.2.0")]);
    assert.match((await fixes(finding([npm]), d))?.[0] ?? "", /→ 1\.2\.0,/);
  });

  it("says what it does not know, and never guesses", async () => {
    const open = await fixes(finding([npm]), deps([vuln("GHSA-a", "left", null)]));
    assert.deepEqual(open, ["left 1.0.0: OSV names no fixed release"]);
    assert.deepEqual(await fixes(finding([npm]), deps(null)), ["left 1.0.0: OSV did not answer"]);
    // The row lists a package this CVE is not about.
    assert.equal(
      await fixes(finding([npm]), deps([vuln("GHSA-b", "left", "2.0.0", [])])),
      undefined,
    );
  });

  it("asks nothing for a finding outside KEV, without a version, or under air gap", async () => {
    const d = deps([]);
    await fixes(finding([npm], false), d);
    await fixes(finding([{ ecosystem: "npm", name: "left" }]), d);
    await fixes(finding([npm]), { ...d, airGap: true });
    assert.equal(d.asked.length, 0);
    const env = { KIT_OSV_API: "https://osv.mirror.invalid/" };
    await fixes(finding([npm]), { ...d, airGap: true, env });
    assert.equal(d.asked[0]?.[0], "https://osv.mirror.invalid/v1/query");
  });
});
