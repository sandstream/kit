import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ASVS_L2_SUBSET } from "./asvs-l2.js";
import {
  buildCoverageEntries,
  buildCoverageReport,
  summarize,
  honestyDisclaimer,
  formatCoverageText,
  evidenceFor,
  indexResults,
  type Bucket,
} from "./coverage.js";
import { buildStandardReport, formatStandardText } from "./standard.js";
import { NIST_800_53 } from "./nist-800-53.js";
import { OWASP_LLM_TOP10 } from "./owasp-llm-top10.js";
import { bumblebeeStaleCatalogVerdict, type SecurityCheckResult } from "../check-security.js";

const VALID_BUCKETS: Bucket[] = ["auto", "gap", "manual", "na"];

/** Every distinct backing-check id across all AUTO controls, deduped. */
function autoCheckNames(): string[] {
  const names = new Set<string>();
  for (const e of buildCoverageEntries()) {
    if (e.bucket === "auto") for (const c of e.checks) names.add(c);
  }
  return [...names];
}

/** Synthesize check results (name → status) as if the scanners had run. */
function resultsFor(status: SecurityCheckResult["status"], names = autoCheckNames()) {
  return names.map(
    (name): SecurityCheckResult => ({ category: "supply-chain", name, status, detail: "fixture" }),
  );
}

describe("coverage mapping", () => {
  it("maps every ASVS subset control exactly once (no holes)", () => {
    const entries = buildCoverageEntries();
    assert.equal(entries.length, ASVS_L2_SUBSET.length);
    const mappedIds = entries.map((e) => e.requirement.id).sort();
    const subsetIds = ASVS_L2_SUBSET.map((r) => r.id).sort();
    assert.deepEqual(mappedIds, subsetIds);
  });

  it("assigns every control a valid bucket", () => {
    for (const e of buildCoverageEntries()) {
      assert.ok(VALID_BUCKETS.includes(e.bucket), `invalid bucket for ${e.requirement.id}`);
    }
  });

  it("AUTO controls cite at least one backing check; MANUAL/NA cite none", () => {
    for (const e of buildCoverageEntries()) {
      if (e.bucket === "auto") {
        assert.ok(e.checks.length > 0, `AUTO ${e.requirement.id} must list backing checks`);
      }
      if (e.bucket === "manual" || e.bucket === "na") {
        assert.equal(
          e.checks.length,
          0,
          `${e.bucket} ${e.requirement.id} must not claim deterministic evidence`,
        );
      }
    }
  });

  it("resolves catalog citations for known checks (reuses rules/catalog.ts)", () => {
    const entries = buildCoverageEntries();
    // V2.10.4 is backed by "secrets scan" -> CWE-798 in the catalog.
    const secrets = entries.find((e) => e.requirement.id === "V2.10.4")!;
    assert.ok(
      secrets.citations.some((c) => c.id === "CWE-798"),
      "V2.10.4 should carry the CWE-798 citation from the catalog",
    );
    // V10.3.2 reuses the R6-dynamic-import self-audit citation (CWE-829).
    const integrity = entries.find((e) => e.requirement.id === "V10.3.2")!;
    assert.ok(integrity.citations.length > 0, "V10.3.2 should carry catalog citations");
  });

  it("is pure + deterministic (identical across repeated builds)", () => {
    const a = JSON.stringify(buildCoverageReport());
    const b = JSON.stringify(buildCoverageReport());
    assert.equal(a, b);
  });

  it("summary tallies sum to the total", () => {
    const s = summarize(buildCoverageEntries());
    assert.equal(s.auto + s.gap + s.manual + s.na, s.total);
    assert.equal(s.total, ASVS_L2_SUBSET.length);
    // The subset is meant to demonstrate real auto coverage AND honest holes.
    assert.ok(s.auto > 0, "expected at least one AUTO control");
    assert.ok(s.gap > 0, "expected at least one honest GAP");
  });
});

describe("coverage honesty disclaimer", () => {
  it("states it is an evidence map, not a compliance attestation", () => {
    const disclaimer = honestyDisclaimer(summarize(buildCoverageEntries()));
    assert.match(disclaimer, /evidence map/i);
    assert.match(disclaimer, /not a compliance attestation/i);
    assert.match(disclaimer, /GRC/);
  });

  it("NEVER emits 'compliant' or 'certified' as a claim", () => {
    const report = buildCoverageReport();
    const haystacks = [
      report.disclaimer,
      formatCoverageText(report),
      JSON.stringify(report),
    ];
    for (const text of haystacks) {
      assert.ok(!/compliant/i.test(text), "must not claim 'compliant'");
      assert.ok(!/certified/i.test(text), "must not claim 'certified'");
    }
  });

  it("an UNBOUND run says AUTO means mapped, not run here, and names --verify", () => {
    // Without this the default output shows a green AUTO next to "secrets are not stored
    // in clear text" and a reader reasonably concludes kit checked it on THIS machine.
    // It checked only that a check is mapped to the control.
    const s = summarize(buildCoverageEntries());
    assert.equal(s.autoVerified, undefined, "this summary must be the unbound one");
    const d = honestyDisclaimer(s);
    assert.match(d, /MAPPED to the control, not that it ran on this machine/);
    assert.match(d, /kit coverage --verify/);
  });

  it("a BOUND run reports verified / failing / unverified instead", () => {
    // The bound branch must not also carry the "run --verify" hint — it IS the verified
    // run, and telling the reader to do what they just did would be noise.
    const s = { ...summarize(buildCoverageEntries()), autoVerified: 6, autoFailing: 0, autoUnrun: 1 };
    const d = honestyDisclaimer(s);
    assert.match(d, /6 verified-passing, 0 FAILING, 1 unverified/);
    assert.match(d, /mapped is not passing/);
    assert.equal(/kit coverage --verify' to bind/.test(d), false);
  });

  it("reports the auto count against the mapped total", () => {
    const s = summarize(buildCoverageEntries());
    const disclaimer = honestyDisclaimer(s);
    assert.match(disclaimer, new RegExp(`auto-verifies ${s.auto} of the ${s.total}`));
    assert.match(disclaimer, /4\.0\.3/);
  });
});

describe("coverage report shape (--json payload)", () => {
  it("carries version, source, disclaimer, summary, and grouped sections", () => {
    const report = buildCoverageReport();
    assert.equal(report.asvsVersion, "4.0.3");
    assert.match(report.sourceUrl, /OWASP\/ASVS/);
    assert.ok(report.disclaimer.length > 0);
    assert.ok(report.sections.length > 0);
    // Sections partition the entries with no loss.
    const flat = report.sections.flatMap((sec) => sec.entries);
    assert.equal(flat.length, report.summary.total);
    // Every entry exposes the fields a GRC consumer needs.
    for (const e of flat) {
      assert.ok(e.requirement.id.length > 0);
      assert.ok(VALID_BUCKETS.includes(e.bucket));
      assert.ok(typeof e.rationale === "string" && e.rationale.length > 0);
      assert.ok(Array.isArray(e.citations));
    }
  });

  it("text rendering includes the disclaimer and bucket labels", () => {
    const text = formatCoverageText(buildCoverageReport());
    assert.match(text, /Evidence map/);
    assert.match(text, /AUTO/);
    assert.match(text, /Summary:/);
  });
});

describe("coverage live evidence binding (--verify, #11)", () => {
  it("evidenceFor: fail beats pass; pass ⇒ verified; nothing ⇒ unrun", () => {
    const m = new Map<string, SecurityCheckResult["status"]>([
      ["a", "pass"],
      ["b", "fail"],
      ["c", "warn"],
    ]);
    assert.equal(evidenceFor(["a", "b"], m), "failing"); // any fail wins
    assert.equal(evidenceFor(["a"], m), "verified"); // a passing backing check
    assert.equal(evidenceFor(["c"], m), "unrun"); // ran but only warned ⇒ not verified
    assert.equal(evidenceFor(["z"], m), "unrun"); // absent ⇒ not verified
  });

  it("static report (no results) carries NO evidence and no live disclaimer line", () => {
    const report = buildCoverageReport();
    assert.equal(report.summary.autoVerified, undefined);
    for (const e of report.sections.flatMap((s) => s.entries)) {
      assert.equal(e.evidence, undefined);
    }
    assert.doesNotMatch(report.disclaimer, /This run/);
  });

  it("all-pass results bind every AUTO control to verified", () => {
    const report = buildCoverageReport(resultsFor("pass"));
    assert.equal(report.summary.autoVerified, report.summary.auto);
    assert.equal(report.summary.autoFailing, 0);
    assert.equal(report.summary.autoUnrun, 0);
    assert.match(report.disclaimer, /verified-passing/);
    assert.match(formatCoverageText(report), /Live \(--verify\)/);
  });

  it("a failing backing check flips its controls to FAILING (never silently green)", () => {
    // Fail exactly one AUTO check; every control citing it must read failing.
    const one = autoCheckNames()[0];
    const results = resultsFor("pass").map((r) =>
      r.name === one ? { ...r, status: "fail" as const } : r,
    );
    const report = buildCoverageReport(results);
    assert.ok(report.summary.autoFailing! >= 1, "the failing check must surface as failing");
    assert.equal(
      report.summary.autoVerified! + report.summary.autoFailing! + report.summary.autoUnrun!,
      report.summary.auto,
    );
    const affected = report.sections
      .flatMap((s) => s.entries)
      .filter((e) => e.bucket === "auto" && e.checks.includes(one));
    for (const e of affected) assert.equal(e.evidence, "failing");
  });

  it("unmatched checks read unrun — a mapped control is not assumed passing", () => {
    // No results at all for the AUTO checks ⇒ every AUTO control is unrun, not verified.
    const report = buildCoverageReport(resultsFor("pass", ["totally-unrelated-check"]));
    assert.equal(report.summary.autoVerified, 0);
    assert.equal(report.summary.autoUnrun, report.summary.auto);
  });

  it("binds self-audit results by ruleId, not just name (#206)", () => {
    // V7.1.1 cites "scan-transcripts" + "R2-secret-argv". A self-audit result whose
    // NAME is human-facing but whose ruleId is R2-secret-argv must bind it.
    const results: SecurityCheckResult[] = [
      {
        category: "self-audit/secret-argv",
        name: "secret leaked via exec error",
        status: "pass",
        detail: "fixture",
        ruleId: "R2-secret-argv",
      },
    ];
    const report = buildCoverageReport(results);
    const v711 = report.sections.flatMap((s) => s.entries).find((e) => e.requirement.id === "V7.1.1")!;
    assert.equal(v711.evidence, "verified");
  });

  it("resolves curated aliases (supply-chain → bumblebee) but never broad categories (#206)", () => {
    // "supply-chain" in the mapping binds to the bumblebee RESULT NAME via the
    // curated alias — an arbitrary result in the supply-chain CATEGORY must not bind.
    const bumblebee: SecurityCheckResult = {
      category: "supply-chain",
      name: "bumblebee (supply-chain)",
      status: "pass",
      detail: "fixture",
    };
    const v1424 = (r: ReturnType<typeof buildCoverageReport>) =>
      r.sections.flatMap((s) => s.entries).find((e) => e.requirement.id === "V14.2.4")!;
    assert.equal(v1424(buildCoverageReport([bumblebee])).evidence, "verified");
    // Same category, different name, no alias ⇒ must NOT verify (no category matching).
    const unrelated: SecurityCheckResult = {
      category: "supply-chain",
      name: "pinned versions",
      status: "pass",
      detail: "fixture",
    };
    assert.equal(v1424(buildCoverageReport([unrelated])).evidence, "unrun");
  });
});

describe("coverage --verify: an incomplete backing row does not verify a control", () => {
  // Measured: NIST 800-53 PT came back "verified" because `agent transcripts` passed, while
  // `secrets scan`, which also backs PT, warned with 13 findings and did not finish.
  const row = (r: Partial<SecurityCheckResult> & { name: string }): SecurityCheckResult => ({
    category: "secrets",
    status: "pass",
    detail: "",
    ...r,
  });
  const secretsWarn = row({
    name: "secrets scan",
    status: "warn",
    hasFindings: true,
    didNotRun: true,
    scanIncomplete: true,
  });
  const transcriptsPass = row({ name: "agent transcripts" });

  it("a warn with findings beside a pass is not verified", () => {
    const byKey = indexResults([secretsWarn, transcriptsPass]);
    assert.equal(evidenceFor(["secrets scan", "scan-transcripts"], byKey), "unrun");
  });

  it("a did-not-run row beside a pass is not verified", () => {
    const notRun = row({ name: "secrets scan", status: "warn", didNotRun: true });
    const byKey = indexResults([notRun, transcriptsPass]);
    assert.equal(evidenceFor(["secrets scan", "scan-transcripts"], byKey), "unrun");
  });

  it("a fail still wins over an incomplete row", () => {
    const byKey = indexResults([secretsWarn, row({ name: "agent transcripts", status: "fail" })]);
    assert.equal(evidenceFor(["secrets scan", "scan-transcripts"], byKey), "failing");
  });

  it("an ordinary warn beside a pass stays verified, as before", () => {
    const byKey = indexResults([row({ name: "secrets scan", status: "warn" }), transcriptsPass]);
    assert.equal(evidenceFor(["secrets scan", "scan-transcripts"], byKey), "verified");
  });

  it("NIST 800-53 PT is not verified by that run", () => {
    const report = buildStandardReport(NIST_800_53, [secretsWarn, transcriptsPass]);
    const pt = report.sections.flatMap((s) => s.entries).find((e) => e.requirement.id === "PT");
    assert.ok(pt, "PT control present");
    assert.equal(pt.evidence, "unrun");
  });
});

describe("coverage --verify: scanner evidence status", () => {
  const name = "bumblebee (supply-chain)";
  const check: SecurityCheckResult = {
    category: "supply-chain",
    name,
    status: "pass",
    detail: "fixture",
  };

  it("requires fresh scanner evidence in both report builders", () => {
    const scan = { packagesScanned: 12 } as Parameters<typeof bumblebeeStaleCatalogVerdict>[0];
    const stale = bumblebeeStaleCatalogVerdict(scan, 111, null);
    assert.equal(stale.status, "pass");
    assert.equal(stale.evidenceStatus, "stale");
    const fresh = { ...check, evidenceStatus: "complete-empty" as const };
    for (const [row, state] of [[stale, "unrun"], [fresh, "verified"]] as const) {
      const asvsReport = buildCoverageReport([row]);
      const llmReport = buildStandardReport(OWASP_LLM_TOP10, [row]);
      const asvs = asvsReport.sections.flatMap((section) => section.entries);
      const llm = llmReport.sections.flatMap((section) => section.entries);
      assert.equal(asvs.find((entry) => entry.requirement.id === "V14.2.4")?.evidence, state);
      assert.equal(llm.find((entry) => entry.requirement.id === "LLM03:2025")?.evidence, state);
      if (state === "unrun") {
        assert.match(formatCoverageText(asvsReport), /V14\.2\.4[^\n]*\n[^\n]*\[unverified\]/);
        assert.match(formatStandardText(llmReport), /LLM03:2025[^\n]*\n[^\n]*\[unverified\]/);
      }
    }
  });

  it("does not verify scanner gaps or an explicitly incomplete run", () => {
    for (const state of [
      "missing",
      "malformed",
      "partial",
      "unsupported",
      "unavailable",
      "stale",
    ] as const) {
      assert.equal(indexResults([{ ...check, evidenceStatus: state }]).get(name), "incomplete");
    }
    const partial: SecurityCheckResult = {
      ...check,
      evidenceStatus: "complete-empty",
      scanIncomplete: true,
    };
    const alongside = { ...check, name: "security policy" };
    const mapped = ["supply-chain", "security policy"];
    assert.equal(evidenceFor(mapped, indexResults([partial, alongside])), "unrun");
    assert.equal(
      evidenceFor(mapped, indexResults([{ ...partial, status: "fail" }, alongside])),
      "failing",
    );
    assert.equal(indexResults([{ ...check, evidenceStatus: "complete" }]).get(name), "pass");
  });
});

describe("coverage --verify: conflicting evidence", () => {
  const [check] = resultsFor("pass", ["bumblebee (supply-chain)"]);

  it("retains failures and incomplete evidence for a repeated name in either order", () => {
    const stale = { ...check, evidenceStatus: "stale" as const };
    const failed = { ...check, status: "fail" as const };
    for (const [row, expected] of [[stale, "unrun"], [failed, "failing"]] as const) {
      for (const results of [[row, check], [check, row]]) {
        const report = buildCoverageReport(results);
        const rows = report.sections.flatMap((section) => section.entries);
        assert.equal(rows.find((entry) => entry.requirement.id === "V14.2.4")?.evidence, expected);
      }
    }
  });

  it("weighs both curated name spellings when the same run reports both", () => {
    const cases = [
      [{ ...check, evidenceStatus: "stale" as const }, { ...check, name: "supply-chain" }, "unrun"],
      [check, { ...check, name: "supply-chain", status: "fail" as const }, "failing"],
    ] as const;
    for (const [first, second, expected] of cases) {
      const report = buildStandardReport(OWASP_LLM_TOP10, [first, second]);
      const rows = report.sections.flatMap((section) => section.entries);
      assert.equal(rows.find((entry) => entry.requirement.id === "LLM03:2025")?.evidence, expected);
    }
  });

  it("retains failed rule-id evidence even when a passing check has a different name", () => {
    const ruleId = "R2-secret-argv";
    const failed = { ...check, ruleId, status: "fail" as const };
    const clean = { ...check, ruleId, name: "another backing check" };
    for (const rows of [[failed, clean], [clean, failed]]) {
      assert.equal(evidenceFor([ruleId], indexResults(rows)), "failing");
    }
  });
});

describe("coverage --verify: a pass that did not look at this repository verifies nothing", () => {
  // Measured: NIST 800-53 SA and SR read "verified" when their only backing row present was
  // `bumblebee (supply-chain)` passing on the baseline profile, whose detail says it read the
  // machine's package roots, "not this repository's dependencies", while `npm audit` failed.
  const bumblebee: SecurityCheckResult = {
    category: "supply-chain",
    name: "bumblebee (supply-chain)",
    status: "pass",
    detail: "no known exposures in 86 packages on this machine (baseline profile: …)",
    outsideRepository: true,
  };
  const npmAudit: SecurityCheckResult = {
    category: "dependency",
    name: "npm audit",
    status: "fail",
    detail: "0 critical, 3 high vulnerabilities",
  };
  const family = (id: string, results: SecurityCheckResult[]) =>
    buildStandardReport(NIST_800_53, results)
      .sections.flatMap((s) => s.entries)
      .find((e) => e.requirement.id === id)?.evidence;

  it("leaves SA and SR unrun, not verified", () => {
    assert.equal(family("SR", [bumblebee, npmAudit]), "unrun");
    assert.equal(family("SA", [bumblebee, npmAudit]), "unrun");
  });

  it("a repository-scoped pass of the same scan still verifies SR", () => {
    const projectScan = { ...bumblebee, outsideRepository: undefined };
    assert.equal(family("SR", [projectScan, npmAudit]), "verified");
  });

  it("a machine-scope fail still fails the control", () => {
    assert.equal(family("SR", [{ ...bumblebee, status: "fail" }]), "failing");
  });

  it("keeps stale and incomplete evidence from an outside-repository pass", () => {
    const projectPass = { ...bumblebee, outsideRepository: undefined };
    const stale = { ...bumblebee, evidenceStatus: "stale" as const };
    const incomplete = { ...bumblebee, scanIncomplete: true as const };
    assert.equal(family("SR", [bumblebee, projectPass]), "verified");
    for (const row of [stale, incomplete]) {
      assert.equal(family("SR", [row, projectPass]), "unrun");
      assert.equal(family("SR", [projectPass, row]), "unrun");
    }
  });
});
