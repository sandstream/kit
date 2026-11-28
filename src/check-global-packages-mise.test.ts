import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { checkGlobalPackages } from "./check-global-packages.js";
import type { ToolConfig } from "./config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const SOCKET = "@socketsecurity/cli";
const VERSION = "1.2.3";
const ADVISORY = "FIXTURE-SOCKET-ADVISORY";
const socketTool = { ["npm:" + SOCKET]: VERSION };

interface PackageIdentity {
  name: string;
  version: string;
}

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-global-mise-"));
  t.after(() => rmTemp(root));
  const home = join(root, "home");
  const project = join(root, "project");
  const installs = join(root, "mise-installs");
  const prefix = join(root, "npm-prefix");
  for (const dir of [home, project]) mkdirSync(dir);

  function install(modules: string, name: string, version: string) {
    const folder = join(modules, ...name.split("/"));
    mkdirSync(folder, { recursive: true });
    writeFileSync(join(folder, "package.json"), JSON.stringify({ name, version }));
  }

  return {
    root: project,
    roots: {
      home,
      env: { MISE_INSTALLS_DIR: installs, NPM_CONFIG_PREFIX: prefix },
      brewPrefixes: [],
      systemPrefix: join(root, "system"),
    },
    installSocket: () =>
      install(
        join(installs, "npm-socketsecurity-cli", VERSION, "lib", "node_modules"),
        SOCKET,
        VERSION,
      ),
    installGlobal: (name: string, version: string) =>
      install(join(prefix, "lib", "node_modules"), name, version),
  };
}

async function scanFixture(
  machine: ReturnType<typeof fixture>,
  tools: ToolConfig,
  nodeProject: boolean,
  vulnerable: (observed: PackageIdentity) => boolean = () => false,
) {
  const scans: PackageIdentity[][] = [];
  const rows = await checkGlobalPackages(
    machine.root,
    {
      platform: "darwin",
      roots: machine.roots,
      installs: () => [],
      detectNode: () => (nodeProject ? { declared: null } : null),
      osvBin: async () => "fixture-osv",
      airGap: async () => ({ enabled: false, mirrors: {} }),
      runOsv: async (_bin, dir) => {
        const lock = JSON.parse(readFileSync(join(dir, "package-lock.json"), "utf8")) as {
          packages: Record<string, { version: string }>;
        };
        const observed = Object.entries(lock.packages)
          .filter(([slot]) => slot !== "")
          .map(([slot, { version }]) => ({
            name: slot.split("node_modules/").at(-1)!,
            version,
          }));
        scans.push(observed);
        const packages = observed.map((entry) => ({
          package: { ...entry, ecosystem: "npm" },
          vulnerabilities: vulnerable(entry) ? [{ id: ADVISORY }] : [],
        }));
        return {
          code: packages.some((entry) => entry.vulnerabilities.length > 0) ? 1 : 0,
          stdout: JSON.stringify({
            results: [{ source: { path: "package-lock.json", type: "lockfile" }, packages }],
          }),
        };
      },
    },
    tools,
  );
  assert.equal(rows.length, 1);
  const [row] = rows;
  assert.equal(row.name, "global npm packages");
  return { row, scans };
}

const socketIdentity = { name: SOCKET, version: VERSION };
const socketAdvisory = ({ name, version }: PackageIdentity) =>
  name === SOCKET && version === VERSION;

it("scans the configured mise Socket package without a Node project", async (t) => {
  const machine = fixture(t);
  machine.installSocket();
  const { row, scans } = await scanFixture(
    machine,
    { ...socketTool, "npm:untracked-fixture": "1.0.0", "aqua:fixture/scanner": "1.0.0" },
    false,
    socketAdvisory,
  );
  assert.deepEqual(scans, [[socketIdentity]]);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "complete");
  assert.deepEqual(row.affected, [socketIdentity]);
  assert.match(row.detail, /@socketsecurity\/cli 1\.2\.3 in mise Kit scanner/);
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      package: { ecosystem: "npm", ...socketIdentity },
      evidence: {
        status: "missing",
        reported: [{ file: "package-lock.json", pattern: ADVISORY }],
      },
    },
  ]);
  assert.doesNotMatch(row.suggestion ?? "", /npm install -g/);
});

it("cannot clear missing configured mise coverage with a clean global npm result", async (t) => {
  const machine = fixture(t);
  machine.installGlobal("global-fixture", VERSION);
  const { row, scans } = await scanFixture(machine, socketTool, true);
  assert.deepEqual(scans, [[{ name: "global-fixture", version: VERSION }]]);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.match(row.detail, /coverage unverified.*mise/i);
});

it("deduplicates matching origins and retains the global update suggestion", async (t) => {
  const machine = fixture(t);
  machine.installSocket();
  machine.installGlobal(SOCKET, VERSION);
  const { row, scans } = await scanFixture(machine, socketTool, true, socketAdvisory);
  assert.deepEqual(scans, [[socketIdentity]]);
  assert.equal(row.evidenceStatus, "complete");
  assert.deepEqual(row.affected, [socketIdentity]);
  assert.match(row.detail, /npm prefix/);
  assert.match(row.detail, /mise Kit scanner/);
  assert.match(row.suggestion ?? "", /npm install -g @socketsecurity\/cli@latest/);
});

it("keeps global update advice scoped to the affected installed version", async (t) => {
  const machine = fixture(t);
  machine.installSocket();
  machine.installGlobal(SOCKET, "1.2.4");
  const { row, scans } = await scanFixture(machine, socketTool, true, socketAdvisory);
  assert.equal(scans.length, 1);
  assert.deepEqual(scans[0].map(({ version }) => version).sort(), [VERSION, "1.2.4"]);
  assert.equal(row.evidenceStatus, "complete");
  assert.deepEqual(row.affected, [socketIdentity]);
  assert.match(row.detail, /@socketsecurity\/cli 1\.2\.3 in mise Kit scanner/);
  assert.doesNotMatch(row.suggestion ?? "", /npm install -g/);
});
