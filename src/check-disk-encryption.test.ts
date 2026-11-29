import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { checkFindingEvidence } from "./check-finding-evidence.js";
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
  });
  it("passes the default homedir store (outside the repo)", () => {
    assert.equal(memoryDirInsideRepo("/home/u/.kit", "/home/u/proj"), false);
    // sibling prefix must not false-positive
    assert.equal(memoryDirInsideRepo("/home/u/project-2/.kit", "/home/u/proj"), false);
  });
});

describe("checkMemoryDirSafety", () => {
  it("returns a well-formed exposure result and never throws", () => {
    const r = checkMemoryDirSafety({
      memoryDir: "outside-fixture",
      repositoryRoot: "inside-fixture",
      configured: false,
    });
    assert.equal(r.category, "exposure");
    assert.ok(["pass", "warn", "skip"].includes(r.status));
    assert.equal(typeof r.detail, "string");
  });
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
      "Protection Status: Protection Off",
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
  const cases = [
    ["darwin", "note: FileVault is Off."],
    ["darwin", "FileVault is On.\nFileVault is Off."],
    ["win32", "Volume D: [other fixture]\nProtection Status: Protection Off"],
    ["win32", "Protection Status: Protection On\nConversion Status: Fully Decrypted"],
    ["win32", "Percentage Encrypted: Fully Decrypted"],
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
    ["win32", "Protection Status: Protection On"],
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

it("reports only the configured lexical memory directory relation without implying a file exists", () => {
  const repositoryRoot = join("private-fixture-repo", "working-tree");
  const memoryDir = join(repositoryRoot, "private-fixture-memory");
  const result = checkFindingEvidence(
    checkMemoryDirSafety({ memoryDir, repositoryRoot, configured: true }),
  );
  assert.equal(result.status, "warn");
  assert.equal(result.severity, "high");
  assert.deepEqual(result.findingSources?.[0].evidence, {
    status: "missing",
    reported: [
      { pattern: "memory-store-inside-repository" },
      { pattern: "KIT_MEMORY_DIR resolves inside the checked project tree" },
    ],
  });
  assert.doesNotMatch(JSON.stringify(result), /private-fixture/);
});
