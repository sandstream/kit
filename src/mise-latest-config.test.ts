import assert from "node:assert/strict";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { checkMiseLatest, migrateMiseLatest, type MiseLatestEnv } from "./check-mise-latest.js";
import { inspectMiseConfigs, replaceMiseConfig } from "./mise-latest-config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { sameIdentity } from "./utils/same-file.js";

function machine(t: TestContext, shim = true) {
  const temporary = mkdtempSync(join(tmpdir(), "kit-mise-latest-config-"));
  t.after(() => rmTemp(temporary));
  const root = realpathSync.native(temporary);
  const project = join(root, "project");
  const home = join(root, "home");
  const data = join(root, "data");
  const shims = join(data, "shims");
  for (const dir of [project, home, shims]) mkdirSync(dir, { recursive: true });
  mkdirSync(join(data, "installs", "npm-fixture", "1.2.3"), { recursive: true });
  const windows = process.platform === "win32";
  if (shim) {
    writeFileSync(join(shims, windows ? "npm.cmd" : "npm"), "fixture only\n");
  }

  const projectFile = join(project, "mise.toml");
  const globalFile = join(root, "mise-global.toml");
  const env: MiseLatestEnv = {
    env: { PATH: shims, MISE_DATA_DIR: data, MISE_GLOBAL_CONFIG_FILE: globalFile },
    home,
    platform: process.platform,
  };
  return { root, project, projectFile, globalFile, env };
}

const latest = '[tools]\n"npm:fixture" = "latest"\n';
const malformed = '[tools]\n"npm:broken" = ["latest"\n';
const pattern = "mise-npm-latest";

function ordinaryRow({ project, env }: ReturnType<typeof machine>) {
  const rows = checkMiseLatest(project, env);
  assert.equal(rows.length, 1);
  return rows[0];
}

function sourceLocations(row: ReturnType<typeof ordinaryRow>) {
  return (row.findingSources ?? []).flatMap(({ evidence }) => {
    assert.equal(evidence.status, "located");
    return evidence.locations;
  });
}

function expectEmpty(row: ReturnType<typeof ordinaryRow>) {
  assert.equal(row.status, "pass");
  assert.equal(row.evidenceStatus, "complete-empty");
  assert.equal(Boolean(row.scanIncomplete), false);
  assert.equal(Boolean(row.hasFindings), false);
  assert.equal(row.findingSources?.length ?? 0, 0);
}

function expectGap(row: ReturnType<typeof ordinaryRow>, status: "malformed" | "unsupported") {
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, status);
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(Boolean(row.hasFindings), false);
  assert.equal(row.findingSources?.length ?? 0, 0);
}

it("reports complete-empty when all scoped mise configs are absent", (t) => {
  expectEmpty(ordinaryRow(machine(t)));
});

it("reports malformed evidence when the only mise config contains broken TOML", (t) => {
  const fixture = machine(t);
  writeFileSync(fixture.projectFile, malformed);
  expectGap(ordinaryRow(fixture), "malformed");
});

it("reports unsupported evidence for a directory at a project mise config path", (t) => {
  const fixture = machine(t);
  mkdirSync(fixture.projectFile);
  expectGap(ordinaryRow(fixture), "unsupported");
});

it("keeps a high finding and its location when the global mise config is malformed", (t) => {
  const fixture = machine(t);
  writeFileSync(fixture.projectFile, latest);
  writeFileSync(fixture.globalFile, malformed);

  const row = ordinaryRow(fixture);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.hasFindings, true);
  assert.equal(row.severity, "high");
  assert.deepEqual(
    row.findingSources?.map(({ severity }) => severity),
    ["high"],
  );
  assert.deepEqual(sourceLocations(row), [{ file: "mise.toml", line: 2, pattern }]);
});

it("keeps the high mise finding when only its file and rule can be reported", (t) => {
  const fixture = machine(t);
  const nested = ["[tools]", '"npm:fixture" = [', '  ["latest"],', "]", ""].join("\n");
  writeFileSync(fixture.projectFile, nested);

  const row = ordinaryRow(fixture);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.hasFindings, true);
  assert.equal(row.severity, "high");
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: { status: "missing", reported: [{ file: "mise.toml", pattern }] },
    },
  ]);
});

it("reports complete-empty for a valid latest pin without a mise npm shim", (t) => {
  const fixture = machine(t, false);
  writeFileSync(fixture.projectFile, latest);
  expectEmpty(ordinaryRow(fixture));
});

it("does not pin a mise tool when a parse gap is the only warning and the npm shim is absent", async (t) => {
  const fixture = machine(t, false);
  writeFileSync(fixture.projectFile, latest);
  writeFileSync(fixture.globalFile, malformed);
  const row = ordinaryRow(fixture);
  assert.equal(row.status, "warn");
  assert.equal(row.scanIncomplete, true);
  assert.equal(Boolean(row.hasFindings), false);

  const migration = await migrateMiseLatest(fixture.project, fixture.env);
  assert.equal(migration.fixed, 0);
  assert.equal(readFileSync(fixture.projectFile, "utf8"), latest);
  assert.equal(readFileSync(fixture.globalFile, "utf8"), malformed);
});

it("locates the active mise version in string, list, inline and dotted declarations", (t) => {
  const fixture = machine(t);
  const config = [
    '# "npm:plain" = "latest"',
    "[env]",
    '"npm:plain" = "latest"',
    "BANNER = '''",
    '"npm:plain" = "latest"',
    "[tools]",
    "'''",
    "[tools]",
    '"npm:plain" = "latest"',
    '"npm:list" = ["2.0.0", { version = "latest" }]',
    '"npm:inline" = { version = "latest" }',
    '"npm:dotted".version = "latest"',
    '"npm:metadata" = { version = "2.0.0", note = "latest" }',
    '"pipx:fixture" = "latest"',
  ].join("\r\n");
  writeFileSync(fixture.projectFile, config);

  const row = ordinaryRow(fixture);
  assert.equal(row.evidenceStatus, "complete");
  assert.equal(row.hasFindings, true);
  assert.deepEqual(
    sourceLocations(row).sort((a, b) => a.line - b.line),
    [9, 10, 11, 12].map((line) => ({ file: "mise.toml", line, pattern })),
  );
});

it("pins only the proved plain mise declaration and preserves other tables", async (t) => {
  const fixture = machine(t);
  const previous = '[env]\n"npm:fixture" = "latest"\n' + latest;
  const next = '[env]\n"npm:fixture" = "latest"\n[tools]\n"npm:fixture" = "1.2.3"\n';
  writeFileSync(fixture.projectFile, previous);
  assert.deepEqual(sourceLocations(ordinaryRow(fixture)), [
    { file: "mise.toml", line: 4, pattern },
  ]);

  const migration = await migrateMiseLatest(fixture.project, fixture.env);
  assert.equal(migration.fixed, 1);
  assert.equal(migration.manual.length, 0);
  assert.equal(readFileSync(fixture.projectFile, "utf8"), next);
  expectEmpty(ordinaryRow(fixture));
});

it("does not replace a mise config edited after inspection", (t) => {
  const fixture = machine(t);
  writeFileSync(fixture.projectFile, latest);
  const { hits, gap } = inspectMiseConfigs(fixture.project, fixture.env.env, fixture.env.home);
  assert.equal(gap, undefined);
  assert.equal(hits.length, 1);
  const [hit] = hits;
  assert.equal(hit.source.bytes.toString("utf8"), latest);
  const edited = latest.replace("latest", "2.24.0");
  assert.equal(edited.length, latest.length);
  writeFileSync(fixture.projectFile, edited);

  assert.equal(replaceMiseConfig(hit.source, latest.replace("latest", "1.2.3")), false);
  assert.equal(readFileSync(fixture.projectFile, "utf8"), edited);
  expectEmpty(ordinaryRow(fixture));
});

const fileSymlink = {
  skip: process.platform === "win32" ? "creating fixture file symlinks requires privileges" : false,
};

it("reports a mise config symlink outside the project as unsupported", fileSymlink, (t) => {
  const fixture = machine(t);
  const target = join(fixture.root, "project-link-target.toml");
  writeFileSync(target, latest);
  symlinkSync(target, fixture.projectFile);
  expectGap(ordinaryRow(fixture), "unsupported");
});

it("reads a mise config symlink to a file inside the project", fileSymlink, (t) => {
  const fixture = machine(t);
  const target = join(fixture.project, "shared-tools.toml");
  writeFileSync(target, latest);
  symlinkSync(target, fixture.projectFile);

  const row = ordinaryRow(fixture);
  assert.equal(row.evidenceStatus, "complete");
  assert.equal(row.hasFindings, true);
  assert.deepEqual(sourceLocations(row), [{ file: "mise.toml", line: 2, pattern }]);
});

it(
  "replaces the global mise target atomically and preserves the configured alias and mode",
  fileSymlink,
  async (t) => {
    const fixture = machine(t);
    const target = join(fixture.root, "global-link-target.toml");
    const previous = "# User-owned shared config\n" + latest;
    writeFileSync(target, previous);
    chmodSync(target, 0o640);
    symlinkSync(target, fixture.globalFile);
    const aliasBefore = lstatSync(fixture.globalFile, { bigint: true });
    const targetBefore = lstatSync(target, { bigint: true });

    const row = ordinaryRow(fixture);
    assert.equal(row.evidenceStatus, "complete");
    assert.equal(row.hasFindings, true);
    assert.deepEqual(sourceLocations(row), [{ file: fixture.globalFile, line: 3, pattern }]);

    const migration = await migrateMiseLatest(fixture.project, fixture.env);
    assert.equal(migration.fixed, 1);
    const aliasAfter = lstatSync(fixture.globalFile, { bigint: true });
    const targetAfter = lstatSync(target, { bigint: true });
    assert.equal(aliasAfter.isSymbolicLink(), true);
    assert.equal(sameIdentity(aliasBefore, aliasAfter), true);
    assert.equal(sameIdentity(targetBefore, targetAfter), false);
    assert.equal(targetAfter.mode & 0o777n, 0o640n);
    assert.equal(readFileSync(fixture.globalFile, "utf8"), previous.replace("latest", "1.2.3"));
    expectEmpty(ordinaryRow(fixture));
  },
);
