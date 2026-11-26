import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { it } from "node:test";
import { imageScanners } from "./image-scan.js";
import { runOsvImageWithCoverage } from "./scan-osv-image.js";
import { settleScanner } from "./scan-result.js";

const id = "sha256:" + "a".repeat(64);
const layers = ["b", "c"].map((part) => "sha256:" + part.repeat(64));
const remote = "ghcr.io/example/image@sha256:" + "d".repeat(64);

const reply = (value: unknown, exitCode = 0) => ({
  ok: exitCode === 0,
  exitCode,
  stdout: JSON.stringify(value),
  stderr: "",
});
const plan = (ref: string) => imageScanners([{ ref, source: "fixture" }], ["osv-scanner"])[0];
const inspect = (refs = [remote]) =>
  reply([{ Id: id, RepoDigests: refs, RootFS: { Type: "layers", Layers: layers } }]);
const native = (resultLayers: string[]) =>
  reply({
    results: [],
    image_metadata: {
      layer_metadata: [
        { is_empty: true, diff_id: "" },
        ...resultLayers.map((diff_id) => ({ is_empty: false, diff_id })),
      ],
    },
  });

it("requires image evidence for a clean OSV response", () => {
  const { run } = settleScanner(plan(remote), reply({ results: [] }));
  assert.equal(run.status, "partial");
  assert.equal(run.reportGap, "missing");
});

it("pulls an absent image, exports by full ID, and accepts the matching layers", async () => {
  const scanner = plan(remote);
  let archive = "";
  const calls: string[][] = [];
  const observed = await runOsvImageWithCoverage(
    tmpdir(),
    scanner.args,
    async (args) => {
      assert.deepEqual(args, [
        "scan",
        "image",
        "--format",
        "json",
        "--archive",
        archive,
        "--all-packages",
      ]);
      assert.equal(existsSync(archive), true);
      return native(layers);
    },
    async (args) => {
      calls.push(args);
      if (args[1] === "inspect") return calls.length === 1 ? reply(null, 1) : inspect();
      if (args[1] === "pull") return reply(null);
      assert.deepEqual(args.slice(-2), ["--", id]);
      archive = args[3];
      await writeFile(archive, "fixture");
      return reply(null);
    },
  );
  assert.deepEqual(calls.slice(0, 3), [
    ["image", "inspect", "--", remote],
    ["image", "pull", "--", remote],
    ["image", "inspect", "--", remote],
  ]);
  assert.equal(existsSync(archive), false);
  const { run } = settleScanner(scanner, observed);
  assert.equal(run.status, "ran");
  assert.equal(run.imageId, id);
});

it("distinguishes missing, malformed, and mismatched layer evidence", async () => {
  const scanner = plan("nginx");
  for (const [report, gap] of [
    [reply({ results: [] }), "missing"],
    [native(["invalid-digest"]), "malformed"],
    [native([...layers].reverse()), "partial"],
  ] as const) {
    const process = await runOsvImageWithCoverage(
      tmpdir(),
      scanner.args,
      async () => report,
      async (args) => {
        if (args[1] === "inspect")
          return reply([
            {
              Id: id,
              RepoTags: ["docker.io/library/nginx:latest"],
              RootFS: { Type: "layers", Layers: layers },
            },
          ]);
        await writeFile(args[3], "fixture");
        return reply(null);
      },
    );
    const { run } = settleScanner(scanner, process);
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, gap);
    assert.equal(run.imageId, undefined);
  }
});

it("keeps findings from an unverified scan when Docker reports another image", async () => {
  const scanner = plan(remote);
  const process = await runOsvImageWithCoverage(
    tmpdir(),
    scanner.args,
    async (args) => {
      assert.deepEqual(args, scanner.args);
      return reply(
        {
          results: [
            {
              packages: [
                {
                  package: { name: "fixture-package", ecosystem: "npm", version: "1.0.0" },
                  vulnerabilities: [{ id: "fixture-advisory" }],
                },
              ],
            },
          ],
        },
        1,
      );
    },
    async () => inspect([remote.replace("example", "other")]),
  );
  const { run, findings } = settleScanner(scanner, process);
  assert.equal(run.status, "partial");
  assert.equal(run.reportGap, "unsupported");
  assert.equal(findings?.length, 1);
});

it("exports an explicitly requested local image ID without requiring a tag", async () => {
  const scanner = plan(id);
  const process = await runOsvImageWithCoverage(
    tmpdir(),
    scanner.args,
    async () => native(layers),
    async (args) => {
      assert.equal(args.at(-1), id);
      if (args[1] === "inspect")
        return reply([{ Id: id, RepoTags: [], RootFS: { Type: "layers", Layers: layers } }]);
      assert.equal(args[1], "save");
      await writeFile(args[3], "fixture");
      return reply(null);
    },
  );
  assert.equal(settleScanner(scanner, process).run.imageId, id);

  const unavailable = await runOsvImageWithCoverage(
    tmpdir(),
    scanner.args,
    async () => assert.fail("remote scanning of a local ID"),
    async (args) => {
      assert.equal(args[1], "inspect");
      return reply(null, 1);
    },
  );
  assert.equal(settleScanner(scanner, unavailable).run.status, "error");
});
