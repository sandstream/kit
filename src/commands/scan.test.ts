/**
 * Characterization tests for `kit scan` (cmdScan). They pin the command's observable behavior
 * before the function is split into helpers: flags, air-gap fail-closed paths, tooling tokens,
 * the baseline, and the three output modes.
 *
 * The CLI runs with a PATH that holds only fake tools, so no real scanner, `mise` or `infisical`
 * on the machine changes the result. `which` is a fake too: it names only the fakes that exist.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { generateKeyPairSync, sign as cryptoSign, createHash } from "node:crypto";
import { rmTemp } from "../temp-cleanup.test-support.js";
import {
  EMPTY_SARIF,
  makeFixture,
  scan,
  SOCKET_FAIL,
  SOCKET_PASS,
  toml,
  tool,
  type Fixture,
} from "./scan.test-support.js";

// Fake tools are POSIX shell scripts, and Windows cannot run them from execFile.
const skip = process.platform === "win32" ? "fake tools are /bin/sh scripts (POSIX only)" : false;

const ANSI = /\x1b\[[0-9;]*m/g;
const plain = (s: string) => s.replace(ANSI, "");

/** A signed threat-data bundle with one artifact that sets env KIT_TD_PROBE. */
function makeBundle(f: Fixture, overrides = {}): { dir: string; pubPath: string } {
  const dir = join(f.dir, ".td");
  mkdirSync(dir);
  const bytes = "db";
  writeFileSync(join(dir, "db.bin"), bytes);
  const manifest = {
    version: 1,
    created: new Date().toISOString(),
    artifacts: [
      {
        path: "db.bin",
        sha256: createHash("sha256").update(bytes).digest("hex"),
        env: "KIT_TD_PROBE",
      },
    ],
    ...overrides,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2));
  writeFileSync(join(dir, "manifest.json"), manifestBytes);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  writeFileSync(
    join(dir, "manifest.json.sig"),
    cryptoSign(null, manifestBytes, privateKey).toString("base64"),
  );
  const pubPath = join(f.dir, ".td.pub");
  writeFileSync(pubPath, publicKey.export({ type: "spki", format: "pem" }) as string);
  return { dir, pubPath };
}

// One fixture per test. Each describe block calls useFixture(), so the blocks stay short.
let f: Fixture;
function useFixture(): void {
  beforeEach(() => {
    f = makeFixture();
  });
  afterEach(async () => {
    await rmTemp(f.dir);
  });
}

describe("kit scan: delegates and output modes", { skip }, () => {
  useFixture();

  it("--list-delegates prints every scanner with its on/off state and exits 0", async () => {
    toml(f, '[scan]\ndelegates = ["socket", "grype"]\n');
    const r = await scan(f, ["--list-delegates"]);
    assert.equal(r.exitCode, 0, r.stderr);
    assert.equal(
      plain(r.stdout),
      [
        "off snyk          sarif  (needs SNYK_TOKEN, cloud-only)",
        "off trivy         sarif",
        "off trivy-config  sarif",
        "on  grype         sarif",
        "off semgrep       sarif  (needs KIT_SEMGREP_CONFIG, cloud-only)",
        "off osv-scanner   osv",
        "on  socket        sarif  (needs SOCKET_SECURITY_API_TOKEN, cloud-only)",
        "",
      ].join("\n"),
    );
  });

  it("text mode: a failing exit-gate scanner is one high finding and exit 1", async () => {
    toml(f, '[scan]\ndelegates = ["socket"]\n');
    tool(f, "socket", SOCKET_FAIL);
    const r = await scan(f, [], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 1, r.stdout + r.stderr);
    const out = plain(r.stdout);
    assert.match(out, /^kit scan {2}external scanners → one merged verdict\n/);
    assert.match(out, /\n {2}✗ socket {2}partial: .*policy coverage/);
    assert.match(out, /\n {2}HIGH {5}socket: [^\n]+ {2}\[socket\]\n/);
    assert.match(out, /\n1 high\/critical\n/);
  });

  it("text mode: incomplete Socket coverage and an absent scanner warn with --allow-no-scanners", async () => {
    toml(f, '[scan]\ndelegates = ["socket", "grype"]\n');
    tool(f, "socket", SOCKET_PASS);
    const r = await scan(f, ["--allow-no-scanners"], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    const out = plain(r.stdout);
    assert.match(out, /\n {2}− grype {2}not-installed[^\n]*\n/);
    assert.match(out, /\n {2}✗ socket {2}partial: .*policy coverage/);
    assert.match(out, /No scanner completed. Scan coverage is unverified/);
    assert.match(out, /\n {2}! [^\n]*grype[^\n]*\n/);
    assert.match(out, /use --strict or \[governance\.scan\] required_scanners to hard-fail/);
  });
});

describe("kit scan: no scanner completed", { skip }, () => {
  useFixture();

  it("fails by default when no scanner completed, and --allow-no-scanners opts out", async () => {
    toml(f, '[scan]\ndelegates = ["grype", "semgrep"]\n');
    const r = await scan(f, []);
    assert.equal(r.exitCode, 1, r.stdout + r.stderr);
    assert.match(
      plain(r.stdout),
      /✗ No scanner completed\. Scan coverage is unverified\. Install a scanner [^\n]*--allow-no-scanners/,
    );
    const allowed = await scan(f, ["--allow-no-scanners", "--json"]);
    assert.equal(allowed.exitCode, 0, allowed.stdout + allowed.stderr);
    assert.match(
      JSON.parse(allowed.stdout).scannerGate.warnings.join("\n"),
      /No scanner completed[^\n]*allowed by --allow-no-scanners/,
    );
    const strict = await scan(f, ["--allow-no-scanners", "--strict"]);
    assert.equal(strict.exitCode, 1, "--strict wins over --allow-no-scanners");
  });
});

describe("kit scan: scanner-health gate", { skip }, () => {
  useFixture();

  it("--strict turns a not-installed scanner into a failure", async () => {
    toml(f, '[scan]\ndelegates = ["socket", "grype"]\n');
    tool(f, "socket", SOCKET_PASS);
    const r = await scan(f, ["--strict"], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 1, r.stdout + r.stderr);
    assert.match(plain(r.stdout), /\n {2}✗ [^\n]*grype[^\n]*\n/);
    assert.doesNotMatch(plain(r.stdout), /hard-fail/);
  });

  it("KIT_CI_STRICT and [governance.scan] required_scanners also fail the gate", async () => {
    tool(f, "socket", SOCKET_PASS);
    toml(f, '[scan]\ndelegates = ["socket", "grype"]\n');
    const viaEnv = await scan(f, [], { SOCKET_SECURITY_API_TOKEN: "t", KIT_CI_STRICT: "1" });
    assert.equal(viaEnv.exitCode, 1, viaEnv.stdout);
    toml(
      f,
      '[scan]\ndelegates = ["socket", "grype"]\n[governance.scan]\nrequired_scanners = ["grype"]\n',
    );
    const viaCfg = await scan(f, [], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(viaCfg.exitCode, 1, viaCfg.stdout);
  });

  it("--json prints runs, findings, suppressed, ok, scannerGate, strict and exploitIntel", async () => {
    toml(f, '[scan]\ndelegates = ["socket"]\n');
    tool(f, "socket", SOCKET_FAIL);
    const r = await scan(f, ["--json"], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 1, r.stderr);
    const j = JSON.parse(r.stdout);
    assert.deepEqual(Object.keys(j), [
      "runs",
      "findings",
      "suppressed",
      "ok",
      "scannerGate",
      "strict",
      "exploitIntel",
      "coverage",
    ]);
    assert.equal(j.runs[0].id, "socket");
    assert.equal(j.runs[0].status, "partial");
    assert.equal(j.runs[0].findings, 1);
    assert.equal(j.coverage, "partial");
    assert.equal(j.findings.length, 1);
    assert.equal(j.findings[0].severity, "high");
    assert.equal(j.suppressed, 0);
    assert.equal(j.ok, false);
    // Socket coverage is partial, so no scanner completed: the gate fails too.
    assert.equal(j.scannerGate.ok, false);
    assert.equal(j.strict, false);
  });

  it("--sarif prints a SARIF log of the findings and keeps the exit code", async () => {
    toml(f, '[scan]\ndelegates = ["socket"]\n');
    tool(f, "socket", SOCKET_FAIL);
    const r = await scan(f, ["--sarif", "--json"], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 1, r.stderr);
    const s = JSON.parse(r.stdout);
    assert.equal(s.version, "2.1.0");
    assert.equal(s.runs[0].results.length, 1);
  });
});

describe("kit scan: baseline and tooling tokens", { skip }, () => {
  useFixture();

  it("--update-baseline accepts the findings; the next run suppresses them and passes", async () => {
    toml(f, '[scan]\ndelegates = ["grype"]\n');
    const sarif = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "grype", rules: [] } },
          results: [{ ruleId: "fixture", level: "error", message: { text: "fixture finding" } }],
        },
      ],
    });
    tool(f, "grype", `echo '${sarif}'`);
    const env = { SOCKET_SECURITY_API_TOKEN: "t" };
    const up = await scan(f, ["--update-baseline"], env);
    assert.equal(up.exitCode, 0, up.stderr);
    assert.match(
      plain(up.stdout),
      /^baseline updated {2}1 scan finding\(s\) accepted into \.kit-baseline\.json\n$/,
    );
    const bl = JSON.parse(readFileSync(join(f.dir, ".kit-baseline.json"), "utf8"));
    assert.equal(JSON.stringify(bl).includes("grype"), true);

    const r = await scan(f, [], env);
    assert.equal(r.exitCode, 0, r.stdout);
    const out = plain(r.stdout);
    assert.match(out, /^kit scan {2}external scanners → one merged verdict {2}\(1 baselined\)\n/);
    assert.match(out, /\n {2}no findings \(after baseline\)\n/);
    const j = JSON.parse((await scan(f, ["--json"], env)).stdout);
    assert.equal(j.suppressed, 1);
    assert.equal(j.ok, true);
  });

  it("a tooling Infisical project supplies a missing scanner token to the scanner only", async () => {
    toml(f, '[scan]\ndelegates = ["socket"]\n[scan.tooling]\nproject_id = "p1"\nenv = "prod"\n');
    tool(
      f,
      "infisical",
      `echo "$@" > "${f.dir}/infisical-args"\necho '[{"key":"SOCKET_SECURITY_API_TOKEN","value":"from-vault"}]'`,
    );
    tool(f, "socket", `[ "$SOCKET_SECURITY_API_TOKEN" = from-vault ] || exit 1\n${SOCKET_PASS}`);
    const r = await scan(f, ["--json", "--allow-no-scanners"]);
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    const run = JSON.parse(r.stdout).runs[0];
    assert.equal(run.id, "socket");
    assert.equal(run.status, "partial");
    assert.equal(run.findings, 0);
    assert.match(readFileSync(join(f.dir, "infisical-args"), "utf8"), /--env prod --projectId p1/);
    assert.equal(r.stdout.includes("from-vault"), false);
  });

  it("without a tooling project, a missing token is no-token", async () => {
    toml(f, '[scan]\ndelegates = ["socket"]\n');
    tool(f, "socket", SOCKET_PASS);
    const j = JSON.parse((await scan(f, ["--json"])).stdout);
    assert.deepEqual(j.runs, [{ id: "socket", status: "no-token", findings: 0 }]);
  });
});

describe("kit scan: air-gap", { skip }, () => {
  useFixture();

  it("air-gap drops cloud-only scanners and names them", async () => {
    toml(f, '[scan]\ndelegates = ["socket", "grype"]\n');
    tool(f, "grype", `echo '${EMPTY_SARIF}'`);
    const r = await scan(f, [], { KIT_AIRGAP: "1", SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    const out = plain(r.stdout);
    assert.match(out, /^air-gap mode: offline scanners only \(skipping cloud-only: socket\)\n/);
    assert.match(out, /\n {2}✓ grype {2}0 finding\(s\)\n/);
    assert.doesNotMatch(out, /socket {2}/);
  });

  it("air-gap warns that a registry KIT_SEMGREP_CONFIG is not run", async () => {
    toml(f, '[scan]\ndelegates = ["grype"]\n');
    tool(f, "grype", `echo '${EMPTY_SARIF}'`);
    const r = await scan(f, [], { KIT_AIRGAP: "1", KIT_SEMGREP_CONFIG: "p/default" });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    assert.match(
      plain(r.stderr),
      /! air-gap: KIT_SEMGREP_CONFIG='p\/default' is a registry config [^\n]*semgrep is NOT run air-gapped/,
    );
  });
});

describe("kit scan: air-gap threat data", { skip }, () => {
  useFixture();

  it("air-gap with a threat-data dir and no public key fails closed before any scanner", async () => {
    toml(f, '[scan]\ndelegates = ["grype"]\n');
    tool(f, "grype", `: > "${f.dir}/grype-ran"\necho '${EMPTY_SARIF}'`);
    const r = await scan(f, [], { KIT_AIRGAP: "1", KIT_THREAT_DATA_DIR: join(f.dir, "td") });
    assert.equal(r.exitCode, 1);
    assert.match(
      plain(r.stderr),
      /✗ air-gap threat-data dir set but no public key [^\n]*\(fail-closed\)/,
    );
    assert.equal(existsSync(join(f.dir, "grype-ran")), false);
  });

  it("air-gap rejects a threat-data bundle that does not verify, before any scanner", async () => {
    toml(f, '[scan]\ndelegates = ["grype"]\n');
    tool(f, "grype", `: > "${f.dir}/grype-ran"\necho '${EMPTY_SARIF}'`);
    const b = makeBundle(f);
    writeFileSync(join(b.dir, "db.bin"), "tampered");
    const r = await scan(f, [], {
      KIT_AIRGAP: "1",
      KIT_THREAT_DATA_DIR: b.dir,
      KIT_THREAT_DATA_PUBKEY: b.pubPath,
    });
    assert.equal(r.exitCode, 1);
    assert.match(plain(r.stderr), /✗ threat-data bundle rejected: [^\n]+ \(fail-closed\)/);
    assert.equal(existsSync(join(f.dir, "grype-ran")), false);
  });

  it("air-gap with a verified bundle passes its env to the scanners", async () => {
    toml(f, '[scan]\ndelegates = ["grype"]\n');
    tool(f, "grype", `echo "$KIT_TD_PROBE" > "${f.dir}/probe"\necho '${EMPTY_SARIF}'`);
    const b = makeBundle(f);
    const r = await scan(f, [], {
      KIT_AIRGAP: "1",
      KIT_THREAT_DATA_DIR: b.dir,
      KIT_THREAT_DATA_PUBKEY: b.pubPath,
    });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    assert.match(
      plain(r.stdout),
      /\nverified threat-data bundle: 1 artifact\(s\) signed \+ checksummed\n/,
    );
    assert.equal(readFileSync(join(f.dir, "probe"), "utf8").trim(), join(b.dir, "db.bin"));
  });
});

describe("kit scan: threat-data evidence", { skip }, () => {
  useFixture();

  function configureBundle(overrides = {}): Record<string, string> {
    toml(f, '[scan]\ndelegates = ["grype"]\n');
    tool(f, "grype", `: > "${f.dir}/grype-ran"\necho '${EMPTY_SARIF}'`);
    const b = makeBundle(f, overrides);
    return { KIT_AIRGAP: "1", KIT_THREAT_DATA_DIR: b.dir, KIT_THREAT_DATA_PUBKEY: b.pubPath };
  }

  for (const [label, overrides, status] of [
    ["unknown version", { version: 999 }, "unsupported"],
    ["empty inventory", { artifacts: [] }, "malformed"],
    ["bad creation date", { created: "2026-02-30T01:00:00Z" }, "malformed"],
  ] as const) {
    it(`rejects a signed bundle with ${label} before starting the scanner`, async () => {
      const r = await scan(f, ["--strict", "--json"], configureBundle(overrides));
      assert.equal(r.exitCode, 1, r.stdout + r.stderr);
      assert.equal(existsSync(join(f.dir, "grype-ran")), false);
      const report = JSON.parse(r.stdout);
      assert.equal(report.ok, false);
      assert.equal(report.coverage, "partial");
      assert.equal(report.scopeGaps[0].kind, "threat-data");
      assert.equal(report.scopeGaps[0].evidenceStatus, status);
    });
  }

  it("reports stale evidence in SARIF and preserves the old baseline", async () => {
    const env = configureBundle({ created: "2000-01-01T00:00:00Z" });
    toml(f, '[scan]\ndelegates = ["grype"]\n[air_gap]\nthreat_data_max_age_days = 30\n');
    const r = await scan(f, ["--sarif"], env);
    assert.equal(r.exitCode, 1, r.stdout + r.stderr);
    const run = JSON.parse(r.stdout).runs[0];
    assert.equal(run.invocations[0].executionSuccessful, false);
    assert.equal(run.properties.scopeGaps[0].evidenceStatus, "stale");
    const baseline = join(f.dir, ".kit-baseline.json");
    const original = '{"scan":{"findings":["previous"]}}\n';
    writeFileSync(baseline, original);
    assert.equal((await scan(f, ["--update-baseline"], env)).exitCode, 1);
    assert.equal(readFileSync(baseline, "utf8"), original);
    assert.equal(existsSync(join(f.dir, "grype-ran")), false);
  });

  it("requires a signed creation date when a maximum age is configured", async () => {
    const env = configureBundle({ created: undefined });
    toml(f, '[scan]\ndelegates = ["grype"]\n[air_gap]\nthreat_data_max_age_days = 30\n');
    const r = await scan(f, ["--json"], env);
    assert.equal(r.exitCode, 1, r.stdout + r.stderr);
    const report = JSON.parse(r.stdout);
    assert.equal(report.ok, false);
    assert.equal(report.scopeGaps[0].evidenceStatus, "missing");
    assert.equal(existsSync(join(f.dir, "grype-ran")), false);
  });

  it("keeps a verified bundle's diagnostic out of machine output", async () => {
    const env = configureBundle();
    for (const flag of ["--json", "--sarif"]) {
      const r = await scan(f, [flag, "--strict"], env);
      assert.equal(r.exitCode, 0, r.stdout + r.stderr);
      const report = JSON.parse(r.stdout);
      if (flag === "--sarif") assert.equal(report.runs[0].invocations[0].executionSuccessful, true);
      else assert.equal(report.ok, true);
      assert.match(plain(r.stderr), /verified threat-data bundle/);
    }
    assert.equal(existsSync(join(f.dir, "grype-ran")), true);
  });
});

describe("kit scan: projects, images and severities", { skip }, () => {
  useFixture();

  it("a [projects] path that does not exist is refused with a warning", async () => {
    toml(f, '[scan]\ndelegates = ["socket"]\n[projects]\npaths = ["missing"]\n');
    tool(f, "socket", SOCKET_PASS);
    const r = await scan(f, ["--allow-no-scanners"], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    assert.match(plain(r.stderr), /! \[projects\] path not scanned: missing \(does not exist\)/);
  });

  it("a [scan] image that is not a valid reference is skipped with a warning", async () => {
    toml(f, '[scan]\ndelegates = ["socket"]\nimages = ["not a valid ref"]\n');
    tool(f, "socket", SOCKET_PASS);
    const r = await scan(f, ["--allow-no-scanners"], { SOCKET_SECURITY_API_TOKEN: "t" });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    assert.match(plain(r.stderr), /! image not scanned: not a valid ref \([^)]+\)/);
  });

  it("a medium finding is printed but does not fail the scan", async () => {
    toml(f, '[scan]\ndelegates = ["grype"]\n');
    const sarif = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "grype",
              rules: [{ id: "R1", properties: { "security-severity": "5.0" } }],
            },
          },
          results: [{ ruleId: "R1", level: "warning", message: { text: "medium thing" } }],
        },
      ],
    });
    tool(f, "grype", `echo '${sarif}'`);
    const r = await scan(f, []);
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    assert.match(plain(r.stdout), /\n {2}MEDIUM {3}[^\n]+ {2}\[grype\]\n/);
    assert.doesNotMatch(plain(r.stdout), /high\/critical/);
  });
});

// osv-scanner keys an npm advisory by GHSA; the CVE that KEV knows is only in `aliases`.
const osvMedium = JSON.stringify({
  results: [
    {
      source: { path: "package-lock.json", type: "lockfile" },
      packages: [
        {
          package: { name: "log4js", version: "1.0.0" },
          vulnerabilities: [
            {
              id: "GHSA-aaaa-bbbb-cccc",
              aliases: ["CVE-2021-44228"],
              summary: "remote code execution",
              database_specific: { severity: "MODERATE" },
            },
          ],
        },
      ],
    },
  ],
});

function seedCache(kev: boolean): string {
  const path = join(f.dir, ".intel.json");
  const at = new Date().toISOString();
  writeFileSync(
    path,
    JSON.stringify({
      v: 2,
      kev: {
        fetchedAt: at,
        catalogVersion: "test",
        dateReleased: at,
        count: 1,
        entries: kev
          ? { "CVE-2021-44228": { dateAdded: "2021-12-10", ransomware: true } }
          : { "CVE-2000-0001": { dateAdded: "2000-01-01", ransomware: false } },
      },
      epss: {
        "CVE-2021-44228": {
          mark: { score: 0.97, percentile: 0.99 },
          scoreDate: at.slice(0, 10),
          verified: true,
          fetchedAt: at,
        },
      },
    }),
  );
  return path;
}

describe("kit scan: CISA KEV and FIRST EPSS", { skip }, () => {
  useFixture();

  it("a medium finding whose CVE alias is in KEV is marked and fails the scan", async () => {
    toml(f, '[scan]\ndelegates = ["osv-scanner"]\n');
    tool(f, "osv-scanner", `echo '${osvMedium}'; exit 1`);
    const r = await scan(f, [], {
      KIT_EXPLOIT_INTEL: "1",
      KIT_EXPLOIT_INTEL_CACHE: seedCache(true),
    });
    assert.equal(r.exitCode, 1, r.stdout + r.stderr);
    const out = plain(r.stdout);
    assert.match(
      out,
      /MEDIUM {3}KEV\+ransomware log4js@1\.0\.0: GHSA-aaaa-bbbb-cccc {2}EPSS 0\.97/,
    );
    assert.match(out, /1 high\/critical \(1 in CISA KEV: exploited in the wild\)/);
  });

  it("the same finding outside KEV keeps its EPSS mark and passes", async () => {
    toml(f, '[scan]\ndelegates = ["osv-scanner"]\n');
    tool(f, "osv-scanner", `echo '${osvMedium}'; exit 1`);
    const r = await scan(f, ["--json"], {
      KIT_EXPLOIT_INTEL: "1",
      KIT_EXPLOIT_INTEL_CACHE: seedCache(false),
    });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    const j = JSON.parse(r.stdout) as {
      findings: { kev?: unknown; epss?: { score: number }; aliases?: string[] }[];
      exploitIntel: { enabled: boolean; kevChecked: boolean; notes: string[] };
    };
    assert.equal(j.findings[0].kev, undefined);
    assert.equal(j.findings[0].epss?.score, 0.97);
    assert.deepEqual(j.findings[0].aliases, ["CVE-2021-44228"]);
    assert.deepEqual(j.exploitIntel, {
      enabled: true,
      kevChecked: true,
      epssChecked: true,
      kevStatus: "complete-empty",
      epssStatus: "complete",
      notes: [],
    });
  });
});

describe("kit scan: CISA KEV and FIRST EPSS when a feed is off or absent", { skip }, () => {
  useFixture();

  it("air gap without a cache warns that KEV was not checked, and --strict fails", async () => {
    toml(f, '[scan]\ndelegates = ["osv-scanner"]\n');
    tool(f, "osv-scanner", `echo '${osvMedium}'; exit 1`);
    const env = {
      KIT_EXPLOIT_INTEL: "1",
      KIT_EXPLOIT_INTEL_CACHE: join(f.dir, "absent.json"),
      KIT_AIRGAP: "1",
    };
    const lenient = await scan(f, [], env);
    assert.equal(lenient.exitCode, 0, lenient.stdout + lenient.stderr);
    assert.match(plain(lenient.stdout), /! CISA KEV not checked: air gap/);
    const strict = await scan(f, ["--strict"], env);
    assert.equal(strict.exitCode, 1, strict.stdout + strict.stderr);
    assert.match(plain(strict.stdout), /✗ CISA KEV not checked: air gap/);
  });

  it("[scan] exploit_intel = false turns it off", async () => {
    toml(f, '[scan]\ndelegates = ["osv-scanner"]\nexploit_intel = false\n');
    tool(f, "osv-scanner", `echo '${osvMedium}'; exit 1`);
    const r = await scan(f, ["--json"], {
      KIT_EXPLOIT_INTEL: "1",
      KIT_EXPLOIT_INTEL_CACHE: seedCache(true),
    });
    assert.equal(r.exitCode, 0, r.stdout + r.stderr);
    assert.equal(
      (JSON.parse(r.stdout) as { exploitIntel: { enabled: boolean } }).exploitIntel.enabled,
      false,
    );
  });
});
