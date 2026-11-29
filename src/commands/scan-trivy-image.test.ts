import assert from "node:assert/strict";
import { readFileSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import type { MergedFinding, ScannerRun } from "../scanners.js";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { makeFixture, scan, toml, tool, type Fixture } from "./scan.test-support.js";

const ref = "registry.example.invalid/fixture/image:sample";
const observedId = "sha256:" + "a".repeat(64);
const otherId = "sha256:" + "b".repeat(64);
const layer = "sha256:" + "c".repeat(64);
const ruleId = "CVE-2099-1337";
const packageName = "fixture-package";
const version = "1.0.0";
const skip = process.platform === "win32" ? "fake scanners and Docker use /bin/sh" : false;

function jsonArg(value: object): string {
  return "'" + JSON.stringify(value).replaceAll("'", "'\\''") + "'";
}

function installTrivy(f: Fixture, imageId: string, requested = ref): void {
  const tagged = requested === ref;
  const project = {
    SchemaVersion: 2,
    ArtifactName: realpathSync(f.dir),
    ArtifactType: "filesystem",
  };
  const vulnerability = {
    VulnerabilityID: ruleId,
    PkgName: packageName,
    InstalledVersion: version,
    Severity: "MEDIUM",
  };
  const native = {
    SchemaVersion: 2,
    ArtifactName: requested,
    ArtifactType: "container_image",
    Metadata: { ImageID: imageId, RepoTags: tagged ? [requested] : [] },
    Results: [
      {
        Target: requested,
        Class: "os-pkgs",
        Type: "alpine",
        Packages: [{ ID: packageName, Name: packageName, Version: version }],
        Vulnerabilities: tagged ? [vulnerability] : [],
      },
    ],
  };
  const finding = {
    ruleId,
    level: "warning",
    message: { text: `Package: ${packageName}\nInstalled Version: ${version}\nFixture finding` },
    locations: [{ physicalLocation: { artifactLocation: { uri: "fixture/image" } } }],
  };
  const sarif = {
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "Trivy" } }, results: tagged ? [finding] : [] }],
  };
  const emptySarif = {
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "Trivy" } }, results: [] }],
  };
  tool(
    f,
    "trivy",
    String.raw`
case "$1" in
  fs) printf '%s' ${jsonArg(project)} ;;
  image) printf '%s\n' "$@" > trivy-image-args.txt; printf '%s' ${jsonArg(native)} ;;
  convert)
    IFS= read -r report < "$6" || :
    case "$report" in
      *'"ArtifactType":"container_image"'*) printf '%s' ${jsonArg(sarif)} ;;
      *) printf '%s' ${jsonArg(emptySarif)} ;;
    esac ;;
  *) exit 2 ;;
esac`,
  );
}

function installOsvArchive(f: Fixture, exitCode: number): void {
  const inspected = [
    { Id: observedId, RepoTags: [ref], RootFS: { Type: "layers", Layers: [layer] } },
  ];
  const report = {
    results: [],
    image_metadata: { layer_metadata: [{ is_empty: false, diff_id: layer }] },
  };
  tool(
    f,
    "docker",
    String.raw`
case "$1 $2" in
  'image inspect')
    [ "$3" = '--' ] && [ "$4" = '${ref}' ] || exit 2
    printf '%s' ${jsonArg(inspected)} ;;
  'image save')
    [ "$3" = '--output' ] && [ "$5" = '--' ] && [ "$6" = '${observedId}' ] || exit 2
    printf '%s' "$6" > docker-saved-id.txt
    printf '%s' 'archive fixture' > "$4" ;;
  *) exit 2 ;;
esac`,
  );
  tool(
    f,
    "osv-scanner",
    String.raw`
if [ "$1 $2" != 'scan image' ]; then exit 128; fi
[ "$6" = '--archive' ] && [ -s "$7" ] || exit 2
printf '%s' ${jsonArg(report)}
exit ${exitCode}`,
  );
}

interface ImageReport {
  runs: ScannerRun[];
  findings: MergedFinding[];
  coverage?: "partial";
  scannerGate: { ok: boolean };
}

function imageArgs(f: Fixture): string[] {
  return readFileSync(join(f.dir, "trivy-image-args.txt"), "utf8").trimEnd().split("\n");
}

for (const { label, osvExit, imageId, complete, gap } of [
  { label: "no independent observation", imageId: observedId, complete: false, gap: "missing" },
  { label: "a matching OSV archive", osvExit: 0, imageId: observedId, complete: true },
  {
    label: "a different OSV archive",
    osvExit: 0,
    imageId: otherId,
    complete: false,
    gap: "partial",
  },
  { label: "a failed OSV run", osvExit: 2, imageId: observedId, complete: false, gap: "missing" },
]) {
  it(`retains a Trivy image finding with ${label}`, { skip }, async (t) => {
    const f = makeFixture();
    t.after(() => rmTemp(f.dir));
    rmSync(join(f.dir, "package.json"));
    const delegates = osvExit === undefined ? '["trivy"]' : '["trivy", "osv-scanner"]';
    toml(f, `[scan]\ndelegates = ${delegates}\nimages = ["${ref}"]\nexploit_intel = false\n`);
    installTrivy(f, imageId);
    if (osvExit !== undefined) installOsvArchive(f, osvExit);

    const result = await scan(f, ["--strict", "--json"]);
    assert.equal(result.exitCode, complete ? 0 : 1, result.stdout + result.stderr);
    const report = JSON.parse(result.stdout) as ImageReport;
    const trivyImage = `trivy:image:${ref}`;
    const trivyRun = report.runs.find(({ id }) => id === trivyImage);
    const osvRun = report.runs.find(({ id }) => id === `osv-scanner:image:${ref}`);
    assert.ok(trivyRun);
    assert.equal(trivyRun.status, complete ? "ran" : "partial");
    assert.equal(trivyRun.reportGap, gap);
    assert.equal(trivyRun.imageId, complete ? imageId : undefined);
    assert.equal(trivyRun.findings, 1);
    assert.deepEqual(imageArgs(f), [
      "image",
      "--format",
      "json",
      "--list-all-pkgs",
      "--quiet",
      ref,
    ]);
    assert.equal(report.coverage, complete ? undefined : "partial");
    assert.equal(report.scannerGate.ok, complete);
    assert.deepEqual(
      report.findings.map(({ name, severity, scanners }) => ({ name, severity, scanners })),
      [{ name: `Trivy: ${ruleId}`, severity: "medium", scanners: [trivyImage] }],
    );
    if (osvExit !== undefined) {
      assert.equal(readFileSync(join(f.dir, "docker-saved-id.txt"), "utf8"), observedId);
      assert.ok(osvRun);
      assert.equal(osvRun.status, osvExit === 0 ? "ran" : "error");
      assert.equal(osvRun.imageId, observedId);
    } else {
      assert.equal(osvRun, undefined);
    }
  });
}

it("completes Trivy coverage for an explicit local image ID with no tag", { skip }, async (t) => {
  const f = makeFixture();
  t.after(() => rmTemp(f.dir));
  toml(f, `[scan]\ndelegates = ["trivy"]\nimages = ["${observedId}"]\nexploit_intel = false\n`);
  installTrivy(f, observedId, observedId);

  const result = await scan(f, ["--strict", "--json"]);
  assert.equal(result.exitCode, 0, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout) as ImageReport;
  const trivyRun = report.runs.find(({ id }) => id === `trivy:image:${observedId}`);
  assert.ok(trivyRun);
  assert.equal(trivyRun.status, "ran");
  assert.equal(trivyRun.imageId, observedId);
  assert.equal(report.coverage, undefined);
  assert.deepEqual(report.findings, []);
  const args = imageArgs(f);
  assert.ok(args.includes("--image-src=docker,containerd,podman"));
  assert.equal(args.at(-1), observedId);
});
