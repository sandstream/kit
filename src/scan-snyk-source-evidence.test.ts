import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { settleScanner } from "./scan-result.js";
import { runSnykWithCoverage } from "./scan-snyk-coverage.js";
import { SCANNERS } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const LOCK = "package-lock.json";
const MANIFEST = "package.json";
const PEER = "peer/package-lock.json";
const UNRELATED = "notes.txt";
const NAME = "fixture-package";
const VERSION = "7.0.0";
const OTHER_VERSION = "6.0.0";
const RULE = "SNYK-JS-FIXTURE-1";
const LOCK_LINE = 7;
const scanner = SCANNERS.find(({ id }) => id === "snyk")!;
assert.equal(scanner.evidence, "snyk");

function manifest(extraVersion?: string) {
  return {
    name: "snyk-line-fixture",
    version: "1.0.0",
    dependencies: { [NAME]: VERSION, ...(extraVersion && { wrapper: "1.0.0" }) },
  };
}

function lockText(extraVersion?: string) {
  const slots = [`    "node_modules/${NAME}": {"version": "${VERSION}"}`];
  if (extraVersion) {
    const parent = { version: "1.0.0", dependencies: { [NAME]: extraVersion } };
    slots.push(
      `    "node_modules/wrapper": ${JSON.stringify(parent)}`,
      `    "node_modules/wrapper/node_modules/${NAME}": {"version": "${extraVersion}"}`,
    );
  }
  return [
    "{",
    '  "name": "snyk-line-fixture",',
    '  "version": "1.0.0",',
    '  "lockfileVersion": 3,',
    '  "packages": {',
    `    "": ${JSON.stringify(manifest(extraVersion))},`,
    slots.join(",\r\n"),
    "  }",
    "}",
  ].join("\r\n");
}

type Inventory = "bound" | "no-identity" | "two-versions" | "mismatched-id";

function scopeReport(root: string, inventory: Inventory, dependencyCount: number) {
  const exact = { id: RULE, name: NAME, version: VERSION, severity: "high" };
  const issues = {
    bound: [exact],
    "no-identity": [{ id: RULE }],
    "two-versions": [exact, { ...exact, version: OTHER_VERSION }],
    "mismatched-id": [{ ...exact, id: "SNYK-JS-FIXTURE-2" }],
  };
  return JSON.stringify({
    path: root,
    displayTargetFile: LOCK,
    packageManager: "npm",
    dependencyCount,
    uniqueCount: 1,
    hasUnknownVersions: false,
    ok: false,
    vulnerabilities: issues[inventory],
  });
}

function sarifReport(
  uri: string,
  line: number,
  dependencyCount: number,
  logicalVersions: readonly string[] = [],
) {
  const results = (logicalVersions.length ? logicalVersions : [undefined]).map((version) => ({
    ruleId: RULE,
    level: "error",
    message: { text: "Synthetic package advisory" },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri },
          region: { startLine: line },
        },
        ...(version && { logicalLocations: [{ fullyQualifiedName: `${NAME}@${version}` }] }),
      },
    ],
  }));
  return JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: { name: "Snyk Open Source", properties: { artifactsScanned: dependencyCount } },
        },
        results,
      },
    ],
  });
}

async function scanFixture(
  t: TestContext,
  {
    uri = MANIFEST,
    line = 1,
    inventory = "bound",
    replace = false,
    extraVersion,
    logicalVersions,
  }: {
    uri?: string;
    line?: number;
    inventory?: Inventory;
    replace?: boolean;
    extraVersion?: string;
    logicalVersions?: readonly string[];
  } = {},
) {
  const fixture = await mkdtemp(join(tmpdir(), "kit-snyk-source-lines-"));
  t.after(() => rmTemp(fixture));
  const root = await realpath(fixture);
  const lock = join(root, LOCK);
  const text = lockText(extraVersion);
  await writeFile(lock, text);
  await writeFile(join(root, MANIFEST), JSON.stringify(manifest(extraVersion)));
  await mkdir(join(root, "peer"));
  await writeFile(join(root, PEER), "\r\n" + lockText());
  await writeFile(join(root, UNRELATED), "Unrelated project note.\n");

  const dependencyCount = extraVersion ? 3 : 1;
  const process = await runSnykWithCoverage(root, scanner.args, async (args, cwd) => {
    assert.equal(cwd, root);
    assert.deepEqual(args.slice(0, -1), scanner.args);
    const option = "--json-file-output=";
    const target = args.at(-1) ?? "";
    assert.ok(target.startsWith(option));
    await writeFile(target.slice(option.length), scopeReport(root, inventory, dependencyCount));
    if (replace) {
      const replacement = join(root, "replacement.json");
      await writeFile(replacement, text);
      await rename(replacement, lock);
    }
    return {
      ok: false,
      exitCode: 1,
      stdout: sarifReport(uri, line, dependencyCount, logicalVersions),
      stderr: "",
    };
  });
  const { run, findings = [] } = settleScanner(scanner, process);
  assert.ok(findings.length > 0);
  for (const finding of findings) {
    assert.equal(finding.name, "Snyk Open Source: " + RULE);
    assert.equal(finding.status, "fail");
    assert.equal(finding.severity, "high");
  }
  return { run, findings };
}

function assertLockLine(findings: Awaited<ReturnType<typeof scanFixture>>["findings"]) {
  assert.equal(findings.length, 1);
  const source = findings[0]?.sourceEvidence;
  assert.ok(source?.status === "located");
  assert.deepEqual(source.locations, [{ file: LOCK, line: LOCK_LINE, pattern: RULE }]);
}

function assertWithoutLine(findings: Awaited<ReturnType<typeof scanFixture>>["findings"]) {
  for (const { sourceEvidence } of findings) {
    assert.notEqual(sourceEvidence?.status, "located");
    assert.ok(sourceEvidence?.reported?.some(({ pattern }) => pattern === RULE));
  }
}

it("uses the verified Snyk lockfile line for a normal manifest placeholder", async (t) => {
  const { run, findings } = await scanFixture(t);
  assert.equal(run.status, "ran");
  assert.deepEqual(run.targetFiles, [LOCK]);
  assertLockLine(findings);
});

it("replaces unrelated Snyk coordinates with the verified lockfile line", async (t) => {
  const peer = await scanFixture(t, { uri: PEER, line: 2 });
  assert.equal(peer.run.status, "partial");
  assertLockLine(peer.findings);
  const unrelated = await scanFixture(t, { uri: UNRELATED });
  assertLockLine(unrelated.findings);
});

it("keeps Snyk findings without lines for unverified package evidence", async (t) => {
  const cases = [
    { inventory: "no-identity" as const },
    { extraVersion: VERSION },
    { inventory: "two-versions" as const, extraVersion: OTHER_VERSION },
    { replace: true },
  ];
  for (const options of cases) {
    const { findings } = await scanFixture(t, options);
    assertWithoutLine(findings);
  }
});

it("keeps the SARIF finding without a line when the Snyk sidecar reports another ID", async (t) => {
  const { run, findings } = await scanFixture(t, { inventory: "mismatched-id" });
  assert.equal(run.status, "partial");
  assertWithoutLine(findings);
});

it("binds each Snyk advisory result to the exact version from its logical location", async (t) => {
  const { run, findings } = await scanFixture(t, {
    inventory: "two-versions",
    extraVersion: OTHER_VERSION,
    logicalVersions: [OTHER_VERSION, VERSION],
  });
  assert.equal(run.status, "ran");
  assert.equal(findings.length, 2);
  const sources = findings.flatMap((finding) => finding.findingSources ?? []);
  assert.deepEqual(
    sources.map(({ package: pkg, evidence }) => [pkg?.version, evidence]),
    [OTHER_VERSION, VERSION].map((version, index) => [
      version,
      {
        status: "located",
        locations: [{ file: LOCK, line: index === 0 ? LOCK_LINE + 2 : LOCK_LINE, pattern: RULE }],
      },
    ]),
  );
});

it("keeps the finding when its Snyk logical package disagrees with the sidecar", async (t) => {
  const { run, findings } = await scanFixture(t, { logicalVersions: [OTHER_VERSION] });
  assert.equal(run.status, "partial");
  assertWithoutLine(findings);
});
