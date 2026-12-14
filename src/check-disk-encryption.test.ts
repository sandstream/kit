import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { governedGitEnv } from "./git-config-source.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import {
  interpretFileVault,
  interpretBitLocker,
  interpretLsblk,
  memoryDirInsideRepo,
  checkMemoryDirSafety,
  checkDiskEncryption,
} from "./check-disk-encryption.js";

describe("interpretFileVault", () => {
  it("detects on / off / unknown", () => {
    assert.equal(interpretFileVault("FileVault is On."), true);
    assert.equal(interpretFileVault("FileVault is Off."), false);
    assert.equal(interpretFileVault("something else"), null);
    assert.equal(interpretFileVault("FileVault is On.\rFileVault is Off."), null);
  });
});

describe("interpretBitLocker", () => {
  it("detects protection on / off / unknown", () => {
    assert.equal(interpretBitLocker("Protection Status: Protection On"), true);
    assert.equal(interpretBitLocker("Protection Status: Protection Off"), false);
    assert.equal(interpretBitLocker("Conversion Status: Fully Decrypted"), false);
    assert.equal(interpretBitLocker("Percentage Encrypted: Fully Decrypted"), null);
    assert.equal(
      interpretBitLocker(
        "Conversion Status: Fully Decrypted\r\nConversion Status: Used Space Only Encrypted",
      ),
      null,
    );
    assert.equal(interpretBitLocker("weird output"), null);
  });
});

describe("interpretLsblk", () => {
  it("returns true only when a crypt device is present", () => {
    assert.equal(interpretLsblk("TYPE\ndisk\npart\ncrypt\nlvm"), true);
    assert.equal(interpretLsblk("TYPE\ndisk\npart\nlvm"), null);
    // must not match substrings like "encrypted" in some other column
    assert.equal(interpretLsblk("TYPE\ncryptosomething"), null);
  });
});

describe("memoryDirInsideRepo", () => {
  it("flags a memory dir inside the repo tree", () => {
    assert.equal(memoryDirInsideRepo("/home/u/proj/.kit", "/home/u/proj"), true);
    assert.equal(memoryDirInsideRepo("/home/u/proj", "/home/u/proj"), true);
    assert.equal(memoryDirInsideRepo(join("/home/u/proj", "..cache"), "/home/u/proj"), true);
  });
  it("passes the default homedir store (outside the repo)", () => {
    assert.equal(memoryDirInsideRepo("/home/u/.kit", "/home/u/proj"), false);
    // sibling prefix must not false-positive
    assert.equal(memoryDirInsideRepo("/home/u/project-2/.kit", "/home/u/proj"), false);
  });
});

describe("checkMemoryDirSafety", () => {
  it("returns a well-formed exposure result and never throws", () => {
    const r = checkMemoryDirSafety();
    assert.equal(r.category, "exposure");
    assert.ok(["pass", "warn", "skip"].includes(r.status));
    assert.equal(typeof r.detail, "string");
  });
});

function memoryLocationFixture(t: TestContext) {
  const scratch = realpathSync.native(mkdtempSync(join(tmpdir(), "kit-memory-location-fixture-")));
  t.after(() => rmTemp(scratch));
  const repository = join(scratch, "private-fixture-repo");
  const child = join(repository, "child");
  mkdirSync(child, { recursive: true });
  execFileSync("git", ["init", "--quiet", repository], {
    env: governedGitEnv(),
    stdio: "ignore",
  });
  return { scratch, repository, child };
}

it("reports a selected memory directory by rule only even with a database outside", (t) => {
  const { scratch, repository, child } = memoryLocationFixture(t);
  const directory = join(repository, "private-fixture-dir");
  const row = checkFindingEvidence(
    checkMemoryDirSafety(child, {
      storageCwd: scratch,
      directory,
      directoryConfigured: true,
      database: join(scratch, "private-fixture-outside.db"),
    }),
  );
  assert.equal(row.status, "warn");
  assert.equal(row.severity, "high");
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "missing",
        reported: [
          { pattern: "memory-store-inside-repository" },
          { pattern: "KIT_MEMORY_DIR resolves inside the checked project tree" },
        ],
      },
    },
  ]);
  assert.doesNotMatch(JSON.stringify(row), /private-fixture/);
});

it("resolves an explicit database from storage cwd and compares it with the checked Git root", (t) => {
  const { scratch, repository, child } = memoryLocationFixture(t);
  const previous = process.env.GIT_WORK_TREE;
  process.env.GIT_WORK_TREE = scratch;
  t.after(() => {
    if (previous === undefined) delete process.env.GIT_WORK_TREE;
    else process.env.GIT_WORK_TREE = previous;
  });
  const options = {
    storageCwd: scratch,
    directory: join(scratch, "state"),
    directoryConfigured: true,
  };
  const row = checkFindingEvidence(
    checkMemoryDirSafety(child, {
      ...options,
      database: join("private-fixture-repo", "private-fixture.db"),
    }),
  );
  assert.equal(row.status, "warn");
  assert.deepEqual(row.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [
      { pattern: "memory-database-inside-repository" },
      { pattern: "KIT_MEMORY_DB resolves inside the checked project tree" },
    ],
  });
  assert.doesNotMatch(JSON.stringify(row), /private-fixture/);
  assert.equal(
    checkMemoryDirSafety(repository, { ...options, database: "private-fixture.db" }).status,
    "pass",
  );
  const both = checkFindingEvidence(
    checkMemoryDirSafety(child, {
      ...options,
      directory: join(repository, "..cache"),
      database: join(repository, "private-fixture.db"),
    }),
  );
  assert.equal(both.findingSources?.length, 2);
  assert.doesNotMatch(JSON.stringify(both), /private-fixture|\.\.cache/);
});

it("reports a default directory once and retains a known finding when a URI is unverified", (t) => {
  const { scratch, repository } = memoryLocationFixture(t);
  const selection = {
    storageCwd: scratch,
    directory: join(repository, ".kit"),
    directoryConfigured: false,
  };
  const defaults = checkFindingEvidence(checkMemoryDirSafety(repository, selection));
  assert.equal(defaults.findingSources?.length, 1);
  assert.equal(
    defaults.findingSources?.[0]?.evidence.reported?.[1]?.pattern,
    "default memory directory resolves inside the checked project tree",
  );
  const partial = checkFindingEvidence(
    checkMemoryDirSafety(repository, {
      ...selection,
      database: "file:private-fixture-uri.db?mode=memory",
    }),
  );
  assert.equal(partial.status, "warn");
  assert.equal(partial.scanIncomplete, true);
  assert.equal(partial.didNotRun, true);
  assert.equal(partial.evidenceStatus, "partial");
  assert.deepEqual(partial.findingSources, defaults.findingSources);
  assert.doesNotMatch(JSON.stringify(partial), /private-fixture/);
});

it("keeps temporary database settings distinct from an unsupported database path", (t) => {
  const { scratch, repository } = memoryLocationFixture(t);
  const selection = {
    storageCwd: repository,
    directory: join(scratch, "state"),
    directoryConfigured: true,
  };
  for (const database of ["", ":memory:"]) {
    const row = checkMemoryDirSafety(repository, { ...selection, database });
    assert.equal(row.status, "pass");
    assert.equal(row.findingSources, undefined);
  }
  const row = checkMemoryDirSafety(repository, { ...selection, database: "file:fixture.db" });
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "unsupported");
  assert.equal(row.hasFindings, undefined);
  assert.equal(row.findingSources, undefined);
  if (process.platform === "win32") {
    const driveRelative = checkMemoryDirSafety(repository, {
      ...selection,
      database: "C:fixture.db",
    });
    assert.equal(driveRelative.evidenceStatus, "unsupported");
  }
});

it("reports verified FileVault off without copying unrelated command output", async () => {
  const result = checkFindingEvidence(
    await checkDiskEncryption({
      ci: false,
      platform: "darwin",
      readStatus: async (file, args, timeout) => {
        assert.deepEqual([file, args, timeout], ["fdesetup", ["status"], 5_000]);
        return "FileVault is Off.\r\nunrelated private-fixture-path\r\n";
      },
    }),
  );
  assert.equal(result.status, "warn");
  assert.equal(result.severity, "high");
  assert.equal(result.hasFindings, true);
  assert.deepEqual(result.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "missing",
        reported: [
          { pattern: "disk-encryption-filevault-off" },
          { pattern: "fdesetup status: FileVault is Off." },
        ],
      },
    },
  ]);
  assert.doesNotMatch(JSON.stringify(result), /private-fixture-path/);
});

it("distinguishes BitLocker protection off from a fully decrypted volume", async () => {
  for (const [response, pattern, witness] of [
    [
      "Protection Status: Protection Off\r\n    Conversion Status: Used Space Only Encrypted",
      "disk-encryption-bitlocker-protection-off",
      "Protection Status: Protection Off",
    ],
    [
      "Conversion Status: Fully Decrypted",
      "disk-encryption-bitlocker-fully-decrypted",
      "Conversion Status: Fully Decrypted",
    ],
  ]) {
    const result = checkFindingEvidence(
      await checkDiskEncryption({
        ci: false,
        platform: "win32",
        readStatus: async (file, args, timeout) => {
          assert.deepEqual([file, args, timeout], ["manage-bde", ["-status", "C:"], 8_000]);
          return `Volume C: [private-fixture-volume]\r\n    ${response}\r\n`;
        },
      }),
    );
    assert.equal(result.status, "warn");
    assert.equal(result.severity, "high");
    assert.deepEqual(result.findingSources?.[0].evidence, {
      status: "missing",
      reported: [{ pattern }, { pattern: `manage-bde -status C: ${witness}` }],
    });
    assert.doesNotMatch(JSON.stringify(result), /private-fixture-volume/);
    if (response.startsWith("Protection Status"))
      assert.doesNotMatch(result.detail, /decrypted|unencrypted/);
  }
});

it("does not promote ambiguous, unavailable, or unscoped operating system evidence", async () => {
  const c = "Volume C: [private-fixture-volume]\r\n[OS Volume]\r\n";
  const d = "Volume D: [private-fixture-other]\r\n";
  const off = "Protection Status: Protection Off\r\n";
  const cases = [
    ["darwin", "note: FileVault is Off."],
    ["darwin", "FileVault is On.\nFileVault is Off."],
    ["win32", d + off],
    ["win32", off],
    ["win32", off + c],
    ["win32", c + off + c + off],
    ["win32", c + d + off],
    ["win32", c + off + "Protection Status: Protection On"],
    ["win32", c + "Protection Status: Protection On\nConversion Status: Fully Decrypted"],
    ["win32", c + off + "Conversion Status: Fully Decrypted\nConversion Status: Fully Encrypted"],
    ["win32", c + "Percentage Encrypted: Fully Decrypted"],
    ["linux", "TYPE\ndisk\npart"],
  ] as const;
  for (const [platform, stdout] of cases) {
    const row = await checkDiskEncryption({ platform, ci: false, readStatus: async () => stdout });
    assert.equal(row.status, "skip");
    assert.equal(row.findingSources, undefined);
  }
  const unavailable = await checkDiskEncryption({
    platform: "darwin",
    ci: false,
    readStatus: async () => {
      throw new Error("private-fixture-error");
    },
  });
  assert.equal(unavailable.status, "skip");
  assert.doesNotMatch(JSON.stringify(unavailable), /private-fixture-error/);
});

it("keeps confirmed on and CI skip outcomes without findings", async () => {
  for (const [platform, stdout] of [
    ["darwin", "FileVault is On."],
    [
      "win32",
      "Volume C: [fixture]\n[OS Volume]\n" +
        "Conversion Status: Used Space Only Encrypted\nProtection Status: Protection On",
    ],
    ["linux", "TYPE\ncrypt"],
  ] as const) {
    const row = await checkDiskEncryption({ platform, ci: false, readStatus: async () => stdout });
    assert.equal(row.status, "pass");
    assert.equal(row.findingSources, undefined);
  }
  let queries = 0;
  const ciRow = await checkDiskEncryption({
    platform: "darwin",
    ci: true,
    readStatus: async () => {
      queries++;
      return "FileVault is Off.";
    },
  });
  assert.equal(ciRow.status, "skip");
  assert.equal(queries, 0);
});
