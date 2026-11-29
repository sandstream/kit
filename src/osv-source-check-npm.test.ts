import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { securityCheckToJson } from "./check-run.js";
import { checkOsvScanner } from "./osv-source-check.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CORE = "core/package-lock.json";
const APP = "app/package-lock.json";
const OPTIONAL = "optional/package-lock.json";
const NAME = "@fixture/check-component";
const ADVISORY = "CVE-2099-0003";
const CORE_VERSION = "1.0.0";
const APP_VERSION = "2.0.0";

function lockText(version: string, siblingVersion: string, padding = "") {
  const direct = JSON.stringify({ version: siblingVersion });
  const nested = JSON.stringify({ version });
  return (
    padding +
    [
      "{",
      '  "lockfileVersion": 3,',
      '  "packages": {',
      '    "": {"name": "fixture-root", "version": "1.0.0"},',
      `    "node_modules/${NAME}": ${direct},`,
      '    "node_modules/wrapper": {"version": "1.0.0"},',
      `    "node_modules/wrapper/node_modules/${NAME}": ${nested}`,
      "  }",
      "}",
    ].join("\r\n")
  );
}

function advisory(
  path: string,
  version: string,
  maxSeverity: string,
  {
    type = "lockfile",
    commit,
    otherVersion = version,
    omitWrapper = false,
  }: {
    type?: string;
    commit?: string;
    otherVersion?: string;
    omitWrapper?: boolean;
  } = {},
) {
  const clean = (name: string, version: string) => ({
    package: { ecosystem: "npm", name, version },
  });
  return {
    source: { path, type },
    packages: [
      ...(omitWrapper ? [] : [clean("wrapper", "1.0.0")]),
      ...(otherVersion === version ? [] : [clean(NAME, otherVersion)]),
      {
        package: { ecosystem: "npm", name: NAME, version, ...(commit && { commit }) },
        vulnerabilities: [{ id: ADVISORY }],
        groups: [{ ids: [ADVISORY], max_severity: maxSeverity }],
      },
    ],
  };
}

async function writeLock(root: string, file: string, text: string) {
  const path = join(root, file);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, text);
}

async function checkFixture(
  t: TestContext,
  {
    replace = false,
    duplicate = false,
    coreType = "lockfile",
    coreCommit,
    omitRequired = false,
    omitPackage = false,
  }: {
    replace?: boolean;
    duplicate?: boolean;
    coreType?: string;
    coreCommit?: string;
    omitRequired?: boolean;
    omitPackage?: boolean;
  } = {},
) {
  const fixture = await mkdtemp(join(tmpdir(), "kit-osv-check-npm-"));
  t.after(() => rmTemp(fixture));
  const root = await realpath(fixture);
  const coreText = lockText(CORE_VERSION, duplicate ? CORE_VERSION : APP_VERSION);
  await writeLock(root, CORE, coreText);
  await writeLock(root, APP, lockText(APP_VERSION, CORE_VERSION, "\r\n\r\n"));
  await writeLock(root, OPTIONAL, lockText(CORE_VERSION, APP_VERSION));
  await writeFile(join(root, "go.mod"), "module example.invalid/fixture\n");
  const check = await checkOsvScanner(
    root,
    {
      resolve: async () => "fixture-osv",
      exec: async (command, args, options) => {
        assert.equal(command, "fixture-osv");
        assert.equal(options?.cwd, root);
        assert.ok(args.includes("--all-packages"));
        assert.ok(args.includes("--offline"));
        if (replace) {
          const replacement = join(root, "replacement.json");
          await writeFile(replacement, coreText);
          await rename(replacement, join(root, CORE));
        }
        const results = [
          advisory(CORE, CORE_VERSION, "4.2", {
            type: coreType,
            commit: coreCommit,
            otherVersion: duplicate ? CORE_VERSION : APP_VERSION,
            omitWrapper: omitPackage,
          }),
          advisory(join(root, APP), APP_VERSION, "8.2", { otherVersion: CORE_VERSION }),
          ...(omitRequired ? [] : [{ source: { path: "go.mod", type: "lockfile" }, packages: [] }]),
        ];
        return { ok: false, exitCode: 1, stdout: JSON.stringify({ results }), stderr: "" };
      },
    },
    true,
  );
  const json = securityCheckToJson(check);
  assert.equal(json.name, "osv-scanner (deps)");
  assert.equal(json.status, "warn");
  assert.equal(json.severity, "high");
  assert.equal(json.findingSources?.length, 2);
  return json;
}

function located(file: string, line: number) {
  return { status: "located", locations: [{ file, line, pattern: ADVISORY }] };
}

it("ties OSV check findings to exact versions in sibling lockfiles", async (t) => {
  const json = await checkFixture(t);
  assert.equal(json.evidenceStatus, "complete");
  assert.equal(json.scanIncomplete, undefined);
  assert.deepEqual(json.findingSources, [
    {
      severity: "medium",
      package: { ecosystem: "npm", name: NAME, version: CORE_VERSION },
      evidence: located(CORE, 7),
    },
    {
      severity: "high",
      package: { ecosystem: "npm", name: NAME, version: APP_VERSION },
      evidence: located(APP, 9),
    },
  ]);
});

it("keeps OSV labels for unverified npm evidence and the sibling's line", async (t) => {
  const cases = [
    { replace: true },
    { duplicate: true },
    { coreType: "sbom" },
    { coreCommit: "deadbeef".repeat(5) },
  ];
  for (const options of cases) {
    const json = await checkFixture(t, options);
    assert.equal(json.evidenceStatus, "duplicate" in options ? "complete" : "partial");
    assert.deepEqual(
      json.findingSources?.map(({ evidence }) => evidence),
      [{ status: "missing", reported: [{ file: CORE, pattern: ADVISORY }] }, located(APP, 9)],
    );
  }
});

it("keeps the verified npm finding when OSV omits a version from the same lockfile", async (t) => {
  const json = await checkFixture(t, { omitPackage: true });
  assert.equal(json.evidenceStatus, "partial");
  assert.equal(json.scanIncomplete, true);
  assert.equal(json.hasFindings, true);
  assert.match(json.detail, /package versions do not match core\/package-lock\.json/);
  assert.deepEqual(
    json.findingSources?.map(({ evidence }) => evidence),
    [located(CORE, 7), located(APP, 9)],
  );
});

it("requires verified npm package evidence even if a reported lockfile has an alternate spelling", async (t) => {
  const fixture = await mkdtemp(join(tmpdir(), "kit-osv-check-source-path-"));
  t.after(() => rmTemp(fixture));
  const root = await realpath(fixture);
  await writeLock(root, CORE, lockText(CORE_VERSION, APP_VERSION));
  for (const path of ["././core/./package-lock.json", "core/../unobserved/package-lock.json"]) {
    const check = await checkOsvScanner(root, {
      resolve: async () => "fixture-osv",
      exec: async () => ({
        ok: true,
        exitCode: 0,
        stdout: JSON.stringify({ results: [{ source: { path, type: "lockfile" }, packages: [] }] }),
        stderr: "",
      }),
    });
    assert.equal(check.status, "warn", path);
    assert.equal(check.evidenceStatus, "partial", path);
  }
});

it("keeps OSV check advisories when the scanner omits a required manifest", async (t) => {
  const json = await checkFixture(t, { omitRequired: true });
  assert.equal(json.evidenceStatus, "partial");
  assert.equal(json.didNotRun, true);
  assert.equal(json.scanIncomplete, true);
  assert.equal(json.hasFindings, true);
  assert.match(json.detail, /go\.mod/);
  assert.deepEqual(
    json.findingSources?.map(({ evidence }) => [evidence.status, evidence.reported?.[0]?.pattern]),
    [
      ["missing", ADVISORY],
      ["missing", ADVISORY],
    ],
  );
});
