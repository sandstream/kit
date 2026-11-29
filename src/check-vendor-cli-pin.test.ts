/**
 * The `vendor CLI: <tool>` check row (kit-research#232): pass, fail on a same-version hash change,
 * warn on a new version, on PATH shadowing and when unpinned, skip with no vendor CLI.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { securityCheckToJson } from "./check-run.js";
import { checkVendorCliPins } from "./check-vendor-cli-pin.js";
import { measureCli, platformKey } from "./vendor-cli-pin.js";
import { pinOne } from "./commands/tools-pin.js";
import { makeFixture, opStub, POSIX_ONLY, type Fixture } from "./vendor-cli-pin.test-support.js";

let f: Fixture;
const rows = (versionOf?: (path: string) => Promise<string | null>) =>
  checkVendorCliPins(f.proj, { store: "1password" }, f.deps, versionOf);
const pinned = async () => assert.equal((await pinOne("op", false, f.deps, f.io)).result, "pinned");

function assertEvidence(row: Awaited<ReturnType<typeof rows>>[number], field: string) {
  const source = readFileSync(join(f.proj, ".kit", "cli-lock.json"), "utf8");
  const line =
    source.split(/\r?\n/).findIndex((text) => text.startsWith(`        "${field}":`)) + 1;
  assert.ok(line > 0);
  const json = securityCheckToJson(row);
  assert.equal(json.hasFindings, true);
  assert.equal(json.scanIncomplete, undefined);
  assert.deepEqual(json.findingSources, [
    {
      severity: row.severity,
      evidence: {
        status: "located",
        locations: [
          {
            file: ".kit/cli-lock.json",
            line,
            pattern: `vendor-cli-${field === "sha256" ? "hash" : field}-drift`,
          },
        ],
      },
    },
  ]);
  assert.equal(JSON.stringify(json).includes(f.root), false);
  assert.equal(JSON.stringify(json).includes("expectedLocatedFindingCount"), false);
}

beforeEach(() => (f = makeFixture()));
afterEach(() => f.done());

describe("vendor CLI check row", { skip: POSIX_ONLY }, () => {
  it("nothing pinned: warn with the exact pin command; no vendor CLI at all: skip", async () => {
    const [r] = await rows();
    assert.equal(r!.status, "warn");
    assert.match(r!.detail, /unpinned: kit runs whatever op is first on PATH/);
    assert.equal(r!.suggestion, "kit tools pin op");
    assert.equal(r!.hasFindings, undefined);
    assert.equal(r!.findingSources, undefined);
    const none = await checkVendorCliPins(f.proj, { store: "env" }, f.deps);
    assert.deepEqual(
      none.map((n) => n.status),
      ["skip"],
    );
  });

  it("unchanged: pass with the pinned version, and the binary is never run", async () => {
    await pinned();
    f.clearLog();
    const [r] = await rows();
    assert.equal(r!.status, "pass");
    assert.match(r!.detail, /op 2\.30\.0 matches its pin/);
    assert.equal(f.logged(), "");
  });

  it("hash changed, version unchanged: fail (the tampering signal)", async () => {
    await pinned();
    f.writeOp(f.bin, opStub("2.30.0", "tampered"));
    const [r] = await rows();
    assert.equal(r!.status, "fail");
    assert.match(r!.detail, /sha256 changed but the version is still 2\.30\.0/);
    assert.match(r!.suggestion!, /kit tools pin --accept op/);
    assertEvidence(r!, "sha256");
  });

  it("version changed: warn, printing the new hash and the accept command", async () => {
    await pinned();
    f.writeOp(f.bin, opStub("2.31.0"));
    const m = await measureCli("op", f.deps);
    const [r] = await rows();
    assert.equal(r!.status, "warn");
    assert.match(r!.detail, /2\.30\.0 → 2\.31\.0/);
    assert.ok(r!.detail.includes(m!.sha256));
    assert.equal(r!.suggestion, "kit tools pin --accept op");
    assertEvidence(r!, "version");
  });

  it("PATH shadow: an identical op earlier on PATH warns", async () => {
    await pinned();
    const shadow = join(f.deps.home, "private-display-fixture");
    f.writeOp(shadow, opStub("2.30.0"));
    f.deps.env = { PATH: `${shadow}:${f.bin}` };
    const [r] = await rows();
    assert.equal(r!.status, "warn");
    assert.match(r!.detail, /different file .*PATH shadowing/);
    assert.doesNotMatch(JSON.stringify(securityCheckToJson(r!)), /private-display-fixture/);
    assertEvidence(r!, "path");
  });
});

describe("vendor CLI pin source matching", { skip: POSIX_ONLY }, () => {
  it("uses the effective escaped CRLF pin and never invokes the drift fixture", async () => {
    await pinned();
    const lockfile = join(f.proj, ".kit", "cli-lock.json");
    const key = platformKey(f.deps);
    const old = JSON.parse(readFileSync(lockfile, "utf8"));
    const pin = old.identity.op[key];
    writeFileSync(
      lockfile,
      [
        "{",
        '  "version": 1,',
        '  "identity": ' + JSON.stringify(old.identity) + ",",
        String.raw`  "\u0069dentity": {`,
        String.raw`    "\u006fp": {`,
        "      " + JSON.stringify(key) + ": {",
        '        "sha256": ' + JSON.stringify("0".repeat(64)) + ",",
        String.raw`        "\u0073ha256": ` + JSON.stringify(pin.sha256) + ",",
        '        "path": ' + JSON.stringify(pin.path) + ",",
        '        "version": ' + JSON.stringify(pin.version),
        "      }",
        "    }",
        "  }",
        "}",
        "",
      ].join("\r\n"),
    );
    f.writeOp(f.bin, opStub("2.30.0", "inert measurement"));
    f.clearLog();
    const [row] = await rows(async () => "2.30.0");
    assert.equal(f.logged(), "");
    assert.equal(row.status, "fail");
    assert.deepEqual(securityCheckToJson(row).findingSources, [
      {
        severity: "high",
        evidence: {
          status: "located",
          locations: [{ file: ".kit/cli-lock.json", line: 8, pattern: "vendor-cli-hash-drift" }],
        },
      },
    ]);
  });
});

describe("vendor CLI provisioning gaps", { skip: POSIX_ONLY }, () => {
  it("distinguishes missing and unreadable provisioning from observed drift", async () => {
    await pinned();
    rmSync(join(f.bin, "op"));
    const [missing] = await rows();
    assert.equal(missing.status, "warn");
    assert.match(missing.detail, /not found/);
    assert.equal(missing.findingSources, undefined);

    f.deps.miseWhich = async () => {
      throw new Error("inert-measurement-detail");
    };
    const [unreadable] = await rows();
    assert.equal(unreadable.status, "warn");
    assert.equal(unreadable.evidenceStatus, "unavailable");
    assert.equal(unreadable.didNotRun, true);
    assert.equal(unreadable.findingSources, undefined);
    assert.doesNotMatch(unreadable.detail, /inert-measurement-detail/);
  });

  it("reports malformed or unreadable pin files without reporting raw lock contents", async () => {
    const lockfile = join(f.proj, ".kit", "cli-lock.json");
    mkdirSync(join(f.proj, ".kit"));
    for (const [status, makeLock] of [
      ["malformed", () => writeFileSync(lockfile, "{ inert-lock-marker")],
      [
        "unavailable",
        () => {
          rmSync(lockfile);
          mkdirSync(lockfile);
        },
      ],
    ] as const) {
      makeLock();
      const [row] = await rows();
      assert.equal(row.status, "warn");
      assert.equal(row.didNotRun, true);
      assert.equal(row.evidenceStatus, status);
      assert.equal(row.findingSources, undefined);
      assert.doesNotMatch(row.detail, /inert-lock-marker/);
    }
  });
});
