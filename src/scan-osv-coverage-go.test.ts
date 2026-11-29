import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it } from "node:test";

import { checkOsvScanner } from "./osv-source-check.js";
import { runOsvWithCoverage } from "./scan-osv-coverage.js";
import { settleScanner } from "./scan-result.js";
import { SCANNERS, scanHealthGate } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const scanner = SCANNERS.find(({ id }) => id === "osv-scanner")!;
const required = { requiredScanners: [scanner.id] };
const advisory = "GO-2099-9101";
const alpha = { ecosystem: "Go", name: "example.invalid/kit-go-alpha", version: "1.1.0" };
const beta = { ecosystem: "Go", name: "example.invalid/kit-go-beta/v2", version: "2.2.0" };
const fork = { ecosystem: "Go", name: "example.invalid/kit-go-fork/v2", version: "2.3.0" };
const legacyArchive = {
  ecosystem: "Go",
  name: "example.invalid/kit-go-legacy-archive",
  version: "1.4.0",
};
const descriptorOnly = {
  ecosystem: "Go",
  name: "example.invalid/kit-go-descriptor",
  version: "1.5.0",
};

type GoModule = typeof alpha;
type ReportedPackage = { package: GoModule; vulnerabilities?: { id: string }[] };

const reference = (pkg: GoModule) => pkg.name + " v" + pkg.version;
const remoteReplacement = "replace " + reference(beta) + " => " + reference(fork);
const versioned = (pkg: GoModule): ReportedPackage => ({ package: pkg });

function goMod(
  dependencies: GoModule[],
  { name = "example.invalid/kit-go-fixture", version = "1.23", directive = "" } = {},
) {
  return [
    "module " + name,
    "",
    "go " + version,
    "",
    ...(dependencies.length
      ? ["require (", ...dependencies.map((pkg) => "\t" + reference(pkg)), ")", ""]
      : []),
    ...(directive ? [directive, ""] : []),
  ].join("\n");
}

function goSource(path: string, ...packages: ReportedPackage[]) {
  return { source: { path, type: "lockfile" }, packages };
}

type ReportedSource = ReturnType<typeof goSource>;

function report(results: ReportedSource[], exitCode = 0) {
  return { ok: exitCode === 0, exitCode, stdout: JSON.stringify({ results }), stderr: "" };
}

async function workspace(inputs: Record<string, string>, use: (root: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), "kit-osv-go-project-"));
  try {
    const root = await realpath(directory);
    for (const [label, text] of Object.entries(inputs)) {
      const path = join(root, label);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, text);
    }
    await use(root);
  } finally {
    rmTemp(directory);
  }
}

async function checkAndScan(root: string, results: ReportedSource[], exitCode = 0) {
  const result = report(results, exitCode);
  const [check, process] = await Promise.all([
    checkOsvScanner(root, {
      resolve: async () => "fixture-osv",
      exec: async (command, argv, options) => {
        assert.equal(command, "fixture-osv");
        assert.equal(options?.cwd, root);
        assert.ok(argv.includes("--all-packages"));
        return result;
      },
    }),
    runOsvWithCoverage(
      root,
      scanner.args,
      async (argv, cwd) => {
        assert.equal(cwd, root);
        assert.ok(argv.includes("--all-packages"));
        return result;
      },
      false,
    ),
  ]);
  return { check, scan: settleScanner(scanner, process) };
}

function expectCoverage(
  { check, scan }: Awaited<ReturnType<typeof checkAndScan>>,
  gap?: "partial" | "unsupported",
) {
  assert.equal(check.status, gap ? "warn" : "pass", check.detail);
  assert.equal(check.evidenceStatus, gap ?? "complete-empty", check.detail);
  assert.equal(Boolean(check.scanIncomplete), Boolean(gap));
  assert.equal(scan.run.status, gap ? "partial" : "ran", scan.run.reason);
  assert.equal(scan.run.reportGap, gap, scan.run.reason);
  assert.equal(scanHealthGate([scan.run], required).ok, !gap);
}

it("requires the exact declared Go versions in each planned manifest", () =>
  workspace(
    {
      "go.mod": goMod([alpha, beta]),
      "nested/go.mod": goMod([beta], { name: "example.invalid/kit-go-nested" }),
    },
    async (root) => {
      const sibling = goSource(join(root, "nested", "go.mod"), versioned(beta));
      const wrongVersion = versioned({ ...beta, version: "2.2.1" });
      for (const rows of [[versioned(alpha)], [versioned(alpha), wrongVersion]]) {
        expectCoverage(await checkAndScan(root, [goSource("go.mod", ...rows), sibling]), "partial");
      }

      const positive = { ...versioned(alpha), vulnerabilities: [{ id: advisory }] };
      const partial = await checkAndScan(root, [goSource("go.mod", positive), sibling], 1);
      expectCoverage(partial, "partial");
      assert.equal(partial.check.hasFindings, true);
      assert.deepEqual(
        partial.check.findingSources?.map(({ package: pkg }) => pkg),
        [alpha],
      );
      assert.deepEqual(
        partial.scan.findings?.map(({ name }) => name),
        [alpha.name + "@" + alpha.version + ": " + advisory],
      );

      expectCoverage(
        await checkAndScan(root, [goSource("go.mod", versioned(alpha), versioned(beta)), sibling]),
      );
    },
  ));

it("uses the remote replacement tuple instead of the original Go require tuple", () =>
  workspace({ "go.mod": goMod([alpha, beta], { directive: remoteReplacement }) }, async (root) => {
    expectCoverage(
      await checkAndScan(root, [goSource("go.mod", versioned(alpha), versioned(beta))]),
      "partial",
    );
    expectCoverage(
      await checkAndScan(root, [goSource("go.mod", versioned(alpha), versioned(fork))]),
    );
  }));

it("requires legacy archive checksums in the Go sum group", () => {
  const checksum = "h1:" + Buffer.alloc(32).toString("base64");
  return workspace(
    {
      "go.mod": goMod([alpha], { version: "1.16" }),
      "go.sum": [
        reference(alpha) + " " + checksum,
        reference(descriptorOnly) + "/go.mod " + checksum,
        reference(legacyArchive) + " " + checksum,
        "",
      ].join("\n"),
    },
    async (root) => {
      const manifest = goSource("go.mod", versioned(alpha));
      expectCoverage(await checkAndScan(root, [manifest, goSource("go.sum")]), "partial");
      expectCoverage(
        await checkAndScan(root, [
          goSource("go.mod", versioned(alpha), versioned(legacyArchive)),
          goSource("go.sum"),
        ]),
        "partial",
      );
      expectCoverage(
        await checkAndScan(root, [manifest, goSource("go.sum", versioned(legacyArchive))]),
      );
    },
  );
});

it("refuses unsupported Go scope even when OSV supplies every manifest", async (t) => {
  const observed = goSource("go.mod", versioned(alpha), versioned(beta));
  const local = { ecosystem: "Go", name: "./local", version: "" };
  const cases: { title: string; inputs: Record<string, string>; reported: ReportedSource[] }[] = [
    {
      title: "active local replacement",
      inputs: {
        "go.mod": goMod([alpha, beta], {
          directive: "replace " + reference(beta) + " => ./local",
        }),
        "local/go.mod": goMod([alpha], { name: beta.name }),
      },
      reported: [
        goSource("go.mod", versioned(alpha), versioned(local)),
        goSource("local/go.mod", versioned(alpha)),
      ],
    },
    {
      title: "excluded required version",
      inputs: { "go.mod": goMod([alpha, beta], { directive: "exclude " + reference(beta) }) },
      reported: [observed],
    },
    {
      title: "workspace override of a required version",
      inputs: {
        "go.work": [
          "go 1.23",
          "",
          "use (",
          "\t./main",
          "\t./peer",
          ")",
          "",
          remoteReplacement,
          "",
        ].join("\n"),
        "main/go.mod": goMod([alpha], { name: "example.invalid/kit-go-main" }),
        "peer/go.mod": goMod([beta], { name: "example.invalid/kit-go-peer" }),
      },
      reported: [
        goSource("main/go.mod", versioned(alpha)),
        goSource("peer/go.mod", versioned(beta)),
      ],
    },
  ];
  for (const { title, inputs, reported } of cases) {
    await t.test(title, () =>
      workspace(inputs, async (root) => {
        expectCoverage(await checkAndScan(root, reported), "unsupported");
      }),
    );
  }
});

it("retains findings when a versioned requirement resolves to a local Go workspace member", () => {
  const peer = { ecosystem: "Go", name: "example.invalid/kit-go-peer", version: "1.2.3" };
  const other = "example.invalid/kit-go-independent";
  const work = "go 1.23.0\n\nuse (\n\t./main\n\t./peer\n)\n";
  const main = goMod([alpha, peer], { name: "example.invalid/kit-go-main", version: "1.23.0" });
  const packageRows = [
    goSource("main/go.mod", versioned(alpha), versioned(peer)),
    goSource("peer/go.mod", versioned(beta)),
  ];
  return workspace(
    {
      "go.work": work,
      "main/go.mod": main,
      "peer/go.mod": goMod([beta], { name: other, version: "1.23.0" }),
    },
    async (root) => {
      expectCoverage(await checkAndScan(root, packageRows));
      await writeFile(
        join(root, "peer", "go.mod"),
        goMod([beta], { name: peer.name, version: "1.23.0" }),
      );

      expectCoverage(await checkAndScan(root, packageRows), "unsupported");
      const positive = { ...versioned(alpha), vulnerabilities: [{ id: advisory }] };
      const partial = await checkAndScan(
        root,
        [goSource("main/go.mod", positive, versioned(peer)), packageRows[1]],
        1,
      );
      expectCoverage(partial, "unsupported");
      assert.match(
        partial.check.detail,
        /versioned Go requirement refers to a local workspace member/,
      );
      assert.equal(partial.check.hasFindings, true);
      assert.deepEqual(
        partial.check.findingSources?.map(({ package: pkg }) => pkg),
        [alpha],
      );
      assert.deepEqual(
        partial.scan.findings?.map(({ name }) => name),
        [alpha.name + "@" + alpha.version + ": " + advisory],
      );
    },
  );
});

it("refuses exact Go version proof after the manifest bytes change during the scan", () => {
  const original = goMod([alpha]);
  return workspace({ "go.mod": original }, async (root) => {
    const changed = await runOsvWithCoverage(
      root,
      scanner.args,
      async () => {
        await writeFile(join(root, "go.mod"), original.replace("go 1.23", "go\t1.23"));
        return report([goSource("go.mod", versioned(alpha))]);
      },
      false,
    );
    const { run } = settleScanner(scanner, changed);
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, "partial");
    assert.match(run.reason ?? "", /go\.mod/);
    assert.equal(scanHealthGate([run], required).ok, false);
  });
});
