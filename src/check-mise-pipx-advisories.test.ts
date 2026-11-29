import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { checkMisePipxAdvisories } from "./check-mise-pipx-advisories.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const tools = { "pipx:lizard": "1.26.1", "pipx:pip-audit": "2.10.0" };
const lizard = { name: "lizard", version: "1.26.1", ecosystem: "PyPI" };
const pipAudit = { name: "pip-audit", version: "2.10.0", ecosystem: "PyPI" };
const known = { package: lizard, vulnerabilities: [{ id: "FIXTURE-LIZARD" }] };
const knownFinding = {
  package: lizard,
  severity: "high",
  evidence: { status: "missing", reported: [{ pattern: "FIXTURE-LIZARD" }] },
};

function writeDistribution(installs: string, name: string, version: string) {
  const venv = join(installs, "pipx-" + name, version, name);
  const dist = join(
    venv,
    "lib",
    "python3.12",
    "site-packages",
    name.replaceAll("-", "_") + "-" + version + ".dist-info",
  );
  mkdirSync(dist, { recursive: true });
  writeFileSync(join(venv, "pyvenv.cfg"), "version = 3.12.0\n");
  writeFileSync(
    join(dist, "METADATA"),
    `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n\n`,
  );
}

function fixture(t: TestContext, installPeer = true) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-mise-pipx-osv-test-")));
  t.after(() => rmTemp(root));
  const installs = join(root, "installs");
  writeDistribution(installs, lizard.name, lizard.version);
  if (installPeer) writeDistribution(installs, pipAudit.name, pipAudit.version);
  return {
    root,
    deps: {
      platform: "darwin",
      roots: { home: root, env: { MISE_INSTALLS_DIR: installs } },
      resolve: async () => "fixture-executable",
      airGap: async () => ({ enabled: false, mirrors: {} }),
    },
  };
}

function output(results: readonly unknown[], exitCode = 0) {
  return { stdout: JSON.stringify({ results }), stderr: "", ok: exitCode === 0, exitCode };
}

const source = { path: "bom.json", type: "sbom" };

it("checks the exact installed Python tuples from the generated SBOM", async (t) => {
  const { root, deps } = fixture(t);
  const [row] = await checkMisePipxAdvisories(root, tools, false, {
    ...deps,
    exec: async (bin, args, options) => {
      assert.equal(bin, "fixture-executable");
      assert.deepEqual(args, ["--all-packages", "--format", "json", "-L", "bom.json"]);
      assert.ok(options?.cwd);
      const file = join(options.cwd, source.path);
      const { bomFormat, components } = JSON.parse(readFileSync(file, "utf8"));
      assert.equal(bomFormat, "CycloneDX");
      assert.deepEqual(components.map(({ purl }: { purl: string }) => purl).sort(), [
        "pkg:pypi/lizard@1.26.1",
        "pkg:pypi/pip-audit@2.10.0",
      ]);
      return output([
        {
          source: { ...source, path: file },
          packages: [{ package: lizard }, { package: { ...pipAudit, name: "Pip_Audit" } }],
        },
      ]);
    },
  });
  assert.equal(row.status, "pass");
  assert.equal(row.evidenceStatus, "complete-empty");
});

it("retains scoped positives when another installed package was not observed", async (t) => {
  const { root, deps } = fixture(t, false);
  const [row] = await checkMisePipxAdvisories(root, tools, false, {
    ...deps,
    exec: async () => output([{ source, packages: [known] }], 1),
  });
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.scanIncomplete, true);
  assert.deepEqual(row.findingSources, [knownFinding]);
  assert.equal(row.suggestion, undefined);
});

it("retains a scoped positive and reports incomplete OSV advisory retrieval", async (t) => {
  const { root, deps } = fixture(t);
  const [row] = await checkMisePipxAdvisories(root, tools, false, {
    ...deps,
    exec: async () => ({
      ...output([{ source, packages: [known, { package: pipAudit }] }], 1),
      stderr: "error when retrieving vulns: context deadline exceeded\n",
    }),
  });
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.scanIncomplete, true);
  assert.match(row.detail, /OSV did not retrieve all advisories/);
  assert.deepEqual(row.findingSources, [knownFinding]);
});

for (const [label, results] of [
  ["no source", []],
  ["wrong source", [{ source: { ...source, path: "peer/bom.json" }, packages: [known] }]],
  ["wrong source type", [{ source: { ...source, type: "lockfile" }, packages: [known] }]],
  [
    "wrong ecosystem",
    [{ source, packages: [{ ...known, package: { ...lizard, ecosystem: "npm" } }] }],
  ],
  [
    "wrong version",
    [{ source, packages: [{ ...known, package: { ...lizard, version: "1.0.0" } }] }],
  ],
  [
    "commit identity",
    [{ source, packages: [{ ...known, package: { ...lizard, commit: "fixture" } }] }],
  ],
] as const) {
  it("withholds coverage and new findings on " + label, async (t) => {
    const { root, deps } = fixture(t);
    const [row] = await checkMisePipxAdvisories(root, tools, false, {
      ...deps,
      exec: async () => output(results, results.length ? 1 : 0),
    });
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(row.evidenceStatus, results.length ? "partial" : "missing");
    assert.equal(row.findingSources, undefined);
  });
}

it("retains a matched finding when another result is from a foreign source", async (t) => {
  const { root, deps } = fixture(t);
  const [row] = await checkMisePipxAdvisories(root, tools, false, {
    ...deps,
    exec: async () =>
      output(
        [
          { source, packages: [known] },
          {
            source: { ...source, path: "peer/bom.json" },
            packages: [{ package: pipAudit, vulnerabilities: [{ id: "FIXTURE-UNBOUND" }] }],
          },
        ],
        1,
      ),
  });
  assert.equal(row.evidenceStatus, "partial");
  assert.deepEqual(row.findingSources, [knownFinding]);
});

it("retains known positives and withholds coverage if the physical SBOM was replaced", async (t) => {
  const { root, deps } = fixture(t);
  const [row] = await checkMisePipxAdvisories(root, tools, false, {
    ...deps,
    exec: async (_bin, _args, options) => {
      assert.ok(options?.cwd);
      const file = join(options.cwd, source.path);
      writeFileSync(file + ".next", readFileSync(file));
      renameSync(file + ".next", file);
      return output([{ source, packages: [known, { package: pipAudit }] }], 1);
    },
  });
  assert.equal(row.evidenceStatus, "partial");
  assert.match(row.detail, /SBOM changed/);
  assert.deepEqual(row.findingSources, [knownFinding]);
});

for (const inherited of [false, true]) {
  it("does not resolve or run OSV in air gap mode with inherited=" + inherited, async (t) => {
    const { root, deps } = fixture(t);
    const resolve = t.mock.fn(async () => "fixture-executable");
    const exec = t.mock.fn(async () => output([]));
    const [row] = await checkMisePipxAdvisories(root, tools, inherited, {
      ...deps,
      airGap: async () => ({ enabled: !inherited, mirrors: {} }),
      resolve,
      exec,
    });
    assert.equal(row.evidenceStatus, "unavailable");
    assert.equal(row.didNotRun, true);
    assert.match(row.detail, /air-gap/);
    assert.equal(resolve.mock.callCount(), 0);
    assert.equal(exec.mock.callCount(), 0);
  });
}
