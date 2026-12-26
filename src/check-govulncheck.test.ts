import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import {
  checkGovulncheck,
  GOVULNCHECK_CHECK,
  govulncheckEnv,
  readGovulncheckStream,
  splitJsonStream,
  type KevResult,
} from "./check-govulncheck.js";
import { runCli } from "./cli-run.test-support.js";
import { makeFixture, toml, tool } from "./commands/scan.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

type Tools = NonNullable<Parameters<typeof checkGovulncheck>[1]>;

// Shape-only messages in the documented protocol v1 layout (golang.org/x/vuln internal/govulncheck).
const config = {
  config: {
    protocol_version: "v1.0.0",
    scanner_name: "govulncheck",
    scanner_version: "v1.1.4",
    db: "https://vuln.go.dev",
    go_version: "go1.24.0",
    scan_level: "symbol",
    scan_mode: "source",
  },
};
const progress = { progress: { message: 'Scanning your code {and} "deps"...' } };
const osv = (id: string, aliases: string[] = []) => ({ osv: { id, aliases, summary: "fixture" } });
const moduleFrame = { module: "example.test/dep", version: "v1.0.0" };
const finding = (id: string, frame: Record<string, unknown>, fixed = "v1.0.1") => ({
  finding: { osv: id, fixed_version: fixed, trace: [frame] },
});
const called = (id: string) =>
  finding(id, { ...moduleFrame, package: "example.test/dep/pkg", function: "Parse" });
const imported = (id: string) => finding(id, { ...moduleFrame, package: "example.test/dep/pkg" });
const required = (id: string) => finding(id, moduleFrame);

/** govulncheck prints indented objects back to back. */
const stream = (...messages: unknown[]) =>
  messages.map((m) => JSON.stringify(m, null, 2)).join("\n");

const fullStream = stream(
  config,
  progress,
  osv("GO-2099-0001", ["CVE-2099-0001", "GHSA-xxxx-xxxx-xxxx"]),
  osv("GO-2099-0002"),
  osv("GO-2099-0003"),
  required("GO-2099-0001"),
  imported("GO-2099-0001"),
  called("GO-2099-0001"),
  called("GO-2099-0001"),
  required("GO-2099-0002"),
  imported("GO-2099-0002"),
  required("GO-2099-0003"),
);

const noKev = async (): Promise<KevResult> => ({ kev: new Set() });

function goModule(t: TestContext, withGoMod = true): string {
  const root = mkdtempSync(join(tmpdir(), "kit-govulncheck-test-"));
  t.after(() => rmTemp(root));
  if (withGoMod) writeFileSync(join(root, "go.mod"), "module example.test/app\n\ngo 1.24\n");
  return root;
}

function scanner(stdout: string, extra: Partial<ExecResult> = {}, calls: unknown[][] = []): Tools {
  return {
    resolve: async () => "/fixture/govulncheck",
    exec: async (...args: unknown[]) => {
      calls.push(args);
      return { stdout, stderr: "", exitCode: 0, ok: true, ...extra };
    },
    kev: noKev,
  };
}

const unexpected: Tools = {
  resolve: async () => assert.fail("unexpected tool discovery"),
  exec: async () => assert.fail("unexpected scanner process"),
  kev: async () => assert.fail("unexpected KEV lookup"),
};

it("splits govulncheck's back-to-back indented objects, braces in strings included", () => {
  const values = splitJsonStream(stream(config, progress, { osv: { id: 'a"}{' } }));
  assert.equal(values?.length, 3);
  assert.deepEqual(JSON.parse(values![1]), progress);
  assert.equal(splitJsonStream('{"a":1}}'), undefined);
  assert.equal(splitJsonStream('{"a":1'), undefined);
  assert.equal(splitJsonStream("[1]"), undefined);
});

it("keeps each advisory at the deepest level its findings reached", () => {
  const report = readGovulncheckStream(fullStream);
  assert.equal(report.gap, undefined);
  assert.equal(report.count, 1);
  assert.deepEqual(
    report.vulns.map((v) => [v.id, v.level]),
    [
      ["GO-2099-0001", "symbol"],
      ["GO-2099-0002", "package"],
      ["GO-2099-0003", "module"],
    ],
  );
  assert.deepEqual(report.aliases.get("GO-2099-0001"), ["CVE-2099-0001"]);
});

it("rejects a stream without protocol v1 symbol-level config", () => {
  assert.equal(readGovulncheckStream(stream(called("GO-2099-0001"))).gap, "malformed");
  const old = { config: { ...config.config, protocol_version: "v0.1.0" } };
  assert.equal(readGovulncheckStream(stream(old)).gap, "unsupported");
  const moduleLevel = { config: { ...config.config, scan_level: "module" } };
  assert.equal(readGovulncheckStream(stream(moduleLevel)).gap, "partial");
  assert.equal(readGovulncheckStream(stream(config, { finding: { osv: "x" } })).gap, "partial");
  assert.equal(readGovulncheckStream("").gap, "missing");
  assert.equal(readGovulncheckStream("not json").gap, "malformed");
});

it("reports a called advisory as a high warning and the rest as not reachable", async (t) => {
  const calls: unknown[][] = [];
  const tools = scanner(fullStream, {}, calls);
  tools.kev = async (cves) => ({ kev: new Set(cves) });
  const [row] = await checkGovulncheck(goModule(t), tools, { KIT_NO_DOWNLOAD: "1" });
  assert.equal(row.name, GOVULNCHECK_CHECK);
  assert.equal(row.status, "warn");
  assert.equal(row.severity, "high");
  assert.equal(row.didNotRun, undefined);
  assert.equal(row.evidenceStatus, "complete");
  assert.match(row.detail, /^1 Go vulnerability called from your code/);
  assert.match(
    row.detail,
    /GO-2099-0001 \(example\.test\/dep v1\.0\.0, fixed in v1\.0\.1, CVE-2099-0001 in CISA KEV or ENISA EU KEV\)/,
  );
  assert.match(
    row.detail,
    /2 advisories in imported or required modules not reachable from your code/,
  );
  assert.doesNotMatch(row.detail, /GO-2099-0002|GO-2099-0003/);
  assert.deepEqual(row.aliases, ["CVE-2099-0001"]);
  assert.equal(row.findingSources?.length, 1);
  assert.deepEqual(row.findingSources?.[0].package, {
    ecosystem: "go",
    name: "example.test/dep",
    version: "v1.0.0",
  });
  const [bin, args, options] = calls[0] as [string, string[], { env: NodeJS.ProcessEnv }];
  assert.equal(bin, "/fixture/govulncheck");
  assert.deepEqual(args, ["-format", "json", "-scan", "symbol", "./..."]);
  assert.equal(options.env.GOTOOLCHAIN, "local");
  assert.equal(options.env.GOPROXY, "off");
});

it("passes when nothing is called and still names what is not reachable", async (t) => {
  const tools = scanner(stream(config, imported("GO-2099-0002"), required("GO-2099-0003")));
  tools.kev = async (cves) =>
    cves.length ? assert.fail("no KEV lookup for unreachable") : { kev: new Set() };
  const [row] = await checkGovulncheck(goModule(t), tools, {});
  assert.equal(row.status, "pass");
  assert.equal(row.severity, undefined);
  assert.match(row.detail, /no Go vulnerability is called from your code; 2 advisories/);
});

it("shows a not-checked row when govulncheck is not installed", async (t) => {
  const tools = { ...unexpected, resolve: async () => null };
  const rows = await checkGovulncheck(goModule(t), tools, {});
  assert.equal(rows.length, 1);
  assert.equal(rows[0].status, "skip");
  assert.match(rows[0].detail, /^not checked: govulncheck not installed/);
  assert.equal(rows[0].evidenceStatus, "unavailable");
});

it("does not run in an air gap, and adds no row outside a Go module", async (t) => {
  const [airGap] = await checkGovulncheck(goModule(t), unexpected, { KIT_AIRGAP: "1" });
  assert.match(airGap.detail, /^not checked: air gap/);
  assert.deepEqual(await checkGovulncheck(goModule(t, false), unexpected, {}), []);
});

it("marks a failed run as unverified and names govulncheck's last error line", async (t) => {
  const tools = scanner("", { ok: false, exitCode: 1, stderr: "loading\ngo: fixture error\n" });
  const [row] = await checkGovulncheck(goModule(t), tools, {});
  assert.equal(row.status, "warn");
  assert.equal(row.didNotRun, true);
  assert.match(row.detail, /exit code 1: go: fixture error/);
});

it("keeps the go command from fetching a toolchain", () => {
  assert.equal(govulncheckEnv({ GOTOOLCHAIN: "auto" }).GOTOOLCHAIN, "local");
  assert.equal(govulncheckEnv({}).GOPROXY, undefined);
});

const posix = {
  skip: process.platform === "win32" ? "fake scanner is a POSIX shell script" : false,
};

async function securityRows(t: TestContext, goMod: boolean, script?: string) {
  const fixture = makeFixture();
  t.after(() => rmTemp(fixture.dir));
  toml(fixture, "version = 1\n[memory]\ntrack_findings = false\n");
  if (goMod) writeFileSync(join(fixture.dir, "go.mod"), "module example.test/app\n\ngo 1.24\n");
  if (script) tool(fixture, "govulncheck", script);
  const run = await runCli(["check", "--category", "security", "--json"], fixture.dir, {
    PATH: fixture.bin,
    KIT_AIRGAP: "0",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_AUDIT_ANCHOR: "0",
    KIT_ADVISORIES: "0",
    KIT_BUMBLEBEE: "0",
    KIT_EXPLOIT_INTEL: "0",
    KIT_SEMGREP_CONFIG: "",
  });
  assert.ok(run.stdout.startsWith("{"), run.stdout + run.stderr);
  const rows = (
    JSON.parse(run.stdout) as { checks: { name: string; status: string; detail: string }[] }
  ).checks;
  return rows.filter((row) => row.name === GOVULNCHECK_CHECK);
}

it("kit check shows the reachability row in a Go module and none elsewhere", posix, async (t) => {
  const body = fullStream.replaceAll("'", "'\\''");
  const script = `[ "$1" = -format ] || exit 2\nprintf '%s\\n' '${body}'`;
  const [row] = await securityRows(t, true, script);
  assert.ok(row, "missing govulncheck row");
  assert.equal(row.status, "warn");
  assert.match(row.detail, /1 Go vulnerability called from your code/);
  const [missing] = await securityRows(t, true);
  assert.match(missing.detail, /not checked: govulncheck not installed/);
  assert.deepEqual(await securityRows(t, false, script), []);
});
