import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs, {
  copyFile,
  lstat,
  mkdtemp,
  readFile,
  stat,
  symlink,
  truncate,
  utimes,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import {
  readPrescanReportPair,
  writePrescanReportPair,
  type PrescanCheckWitness,
} from "./security-prescan-coverage-io.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const witnesses = [
  { repo: "/synthetic/repo one", scope: "a".repeat(64), history: "b".repeat(64) },
  { repo: String.raw`C:\synthetic\repo two`, scope: "c".repeat(64), history: "d".repeat(64) },
];
const bumblebee = [{ repo: witnesses[0].repo, catalog: "e".repeat(64) }];
const builtinChecks = [
  { repo: witnesses[0].repo, check: "gitignore-holes", scope: "f".repeat(64) },
  { repo: witnesses[0].repo, check: "tracked-secret-files", scope: "e".repeat(64) },
  { repo: witnesses[1].repo, check: "gitignore-holes", scope: "d".repeat(64) },
] satisfies PrescanCheckWitness[];
const jsonl = '\uFEFF{"repo":"/synthetic/café"}\r\n';
const startedAt = "2026-11-27T09:59:54.456Z";
const observedAt = "2026-11-27T10:00:00.123Z";
const afterObservation = "2026-11-27T10:00:00.124Z";

async function reportFile(t: TestContext): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "kit-prescan-coverage-"));
  t.after(() => rmTemp(directory));
  return join(directory, "prescan.jsonl");
}

it("binds npm and Gitleaks evidence to the same unchanged report", async (t) => {
  const path = await reportFile(t);
  const npmAudit = [{ repo: witnesses[0].repo, lockfile: "npm-shrinkwrap.json" }] as const;
  const sidecar = await writePrescanReportPair(path, jsonl, witnesses, observedAt, {
    startedAt,
    npmAudit,
  });
  assert.ok(sidecar);
  assert.match(await readFile(sidecar, "utf8"), /kit-prescan-coverage\/v2/);
  const bytes = Buffer.from(jsonl);
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes,
    coverageStatus: "verified",
    coverage: witnesses,
    npmAudit,
    startedAt,
    observedAt,
  });
  const changed = Buffer.concat([bytes, Buffer.from("\n")]);
  await writeFile(path, changed);
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: changed,
    coverageStatus: "mismatched",
  });
});

it("binds all scanner witnesses to a v3 report and preserves its exact bytes", async (t) => {
  const path = await reportFile(t);
  const npmAudit = [{ repo: witnesses[0].repo, lockfile: "package-lock.json" }] as const;
  const sidecar = await writePrescanReportPair(path, jsonl, witnesses, observedAt, {
    startedAt,
    npmAudit,
    bumblebee,
  });
  assert.ok(sidecar);
  assert.equal(JSON.parse(await readFile(sidecar, "utf8")).version, "kit-prescan-coverage/v3");
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: Buffer.from(jsonl),
    coverageStatus: "verified",
    coverage: witnesses,
    npmAudit,
    bumblebee,
    startedAt,
    observedAt,
  });
  await writeFile(path, "\n");
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: Buffer.from("\n"),
    coverageStatus: "mismatched",
  });
});

it("accepts Bumblebee-only reports and rejects malformed Bumblebee witness data", async (t) => {
  const path = await reportFile(t);
  const sidecar = await writePrescanReportPair(path, jsonl, [], observedAt, { bumblebee });
  assert.ok(sidecar);
  const envelope = JSON.parse(await readFile(sidecar, "utf8"));
  assert.equal(envelope.version, "kit-prescan-coverage/v3");
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: Buffer.from(jsonl),
    coverageStatus: "verified",
    coverage: [],
    bumblebee,
    startedAt: observedAt,
    observedAt,
  });
  const [witness] = bumblebee;
  const invalid = [
    undefined,
    [],
    [witness, witness],
    [{ ...witness, catalog: "E".repeat(64) }],
    [{ ...witness, catalog: "e".repeat(63) }],
    [{ ...witness, extra: true }],
  ];
  for (const rows of invalid) {
    await writeFile(sidecar, JSON.stringify({ ...envelope, bumblebee: rows }));
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: Buffer.from(jsonl),
      coverageStatus: "malformed",
    });
  }
});

it("round trips independent built-in checks without a scanner witness", async (t) => {
  const path = await reportFile(t);
  const sidecar = await writePrescanReportPair(path, jsonl, [], observedAt, { builtinChecks });
  assert.ok(sidecar);
  const envelope = JSON.parse(await readFile(sidecar, "utf8"));
  assert.equal(envelope.version, "kit-prescan-coverage/v4");
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: Buffer.from(jsonl),
    coverageStatus: "verified",
    coverage: [],
    builtinChecks,
    startedAt: observedAt,
    observedAt,
  });
});

it("keeps every scanner witness in v4 and verifies original bytes and generation", async (t) => {
  const path = await reportFile(t);
  const npmAudit = [{ repo: witnesses[0].repo, lockfile: "package-lock.json" }] as const;
  const sidecar = await writePrescanReportPair(path, jsonl, witnesses, observedAt, {
    startedAt,
    npmAudit,
    bumblebee,
    builtinChecks,
  });
  assert.ok(sidecar);
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: Buffer.from(jsonl),
    coverageStatus: "verified",
    coverage: witnesses,
    npmAudit,
    bumblebee,
    builtinChecks,
    startedAt,
    observedAt,
  });

  await utimes(path, new Date(0), new Date(0));
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: Buffer.from(jsonl),
    coverageStatus: "stale",
  });
  await writeFile(path, "\n");
  assert.deepEqual(await readPrescanReportPair(path), {
    bytes: Buffer.from("\n"),
    coverageStatus: "mismatched",
  });
});

it("does not give v4 credit for repeated or malformed built-in witnesses", async (t) => {
  const path = await reportFile(t);
  const sidecar = await writePrescanReportPair(path, jsonl, [], observedAt, { builtinChecks });
  assert.ok(sidecar);
  const envelope = JSON.parse(await readFile(sidecar, "utf8"));
  const [witness] = builtinChecks;
  const invalid = [
    undefined,
    [],
    [witness, { ...witness, scope: "a".repeat(64) }],
    [{ ...witness, check: "github-meta" }],
    [{ ...witness, scope: "F".repeat(64) }],
    [{ ...witness, scope: "f".repeat(63) }],
    [{ ...witness, repo: "" }],
    [{ ...witness, extra: true }],
  ];
  for (const rows of invalid) {
    await writeFile(sidecar, JSON.stringify({ ...envelope, builtinChecks: rows }));
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: Buffer.from(jsonl),
      coverageStatus: "malformed",
    });
  }
});

describe("prescan coverage companion publication", () => {
  it("keeps exact JSONL bytes and verifies both typed witnesses", async (t) => {
    const path = await reportFile(t);
    const sidecar = await writePrescanReportPair(path, jsonl, witnesses, observedAt, { startedAt });
    assert.equal(sidecar, `${path}.coverage.json`);
    const bytes = Buffer.from(jsonl);
    assert.deepEqual(await readFile(path), bytes);
    const envelope = JSON.parse(await readFile(`${path}.coverage.json`, "utf8"));
    assert.equal(envelope.version, "kit-prescan-coverage/v1");
    assert.equal(envelope.scanner, "gitleaks");
    assert.equal(envelope.startedAt, startedAt);
    assert.equal(envelope.observedAt, observedAt);
    assert.equal(envelope.reportSha256, createHash("sha256").update(bytes).digest("hex"));
    assert.match(envelope.generationSha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes,
      coverageStatus: "verified",
      coverage: witnesses,
      startedAt,
      observedAt,
    });
    if (process.platform !== "win32") {
      assert.equal((await stat(path)).mode & 0o777, 0o600);
      assert.equal((await stat(`${path}.coverage.json`)).mode & 0o777, 0o600);
    }
  });

  it("reads legacy reports and leaves a report without witnesses readable by itself", async (t) => {
    const path = await reportFile(t);
    const legacyBytes = Buffer.from([0xff, 0x0a]);
    await writeFile(path, legacyBytes);
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: legacyBytes,
      coverageStatus: "missing",
    });
    const next = `${path}.next`;
    assert.equal(await writePrescanReportPair(next, "\n", [], observedAt), undefined);
    assert.deepEqual(await readPrescanReportPair(next), {
      bytes: Buffer.from("\n"),
      coverageStatus: "missing",
    });
  });

  it("refuses replacement of a prior pair and never attaches a colliding companion", async (t) => {
    const path = await reportFile(t);
    assert.ok(await writePrescanReportPair(path, "\n", witnesses, observedAt));
    await assert.rejects(writePrescanReportPair(path, jsonl, [], observedAt), { code: "EEXIST" });
    const second = `${path}.other`;
    await copyFile(`${path}.coverage.json`, `${second}.coverage.json`);
    assert.equal(await writePrescanReportPair(second, "\n", witnesses, observedAt), undefined);
    const bytes = Buffer.from("\n");
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes,
      coverageStatus: "verified",
      coverage: witnesses,
      startedAt: observedAt,
      observedAt,
    });
    assert.deepEqual(await readPrescanReportPair(second), { bytes, coverageStatus: "stale" });
  });
});

describe("prescan coverage observation times", () => {
  it("keeps findings when observation time is noncanonical", async (t) => {
    const path = await reportFile(t);
    const alternate = "2026-11-27T11:00:00.123+01:00";
    assert.equal(await writePrescanReportPair(path, jsonl, witnesses, alternate), undefined);
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: Buffer.from(jsonl),
      coverageStatus: "missing",
    });
  });

  it("keeps findings without publishing a backwards observation window", async (t) => {
    const path = await reportFile(t);
    assert.equal(
      await writePrescanReportPair(path, jsonl, witnesses, observedAt, {
        startedAt: afterObservation,
      }),
      undefined,
    );
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: Buffer.from(jsonl),
      coverageStatus: "missing",
    });
  });
});

function malformedVariants(text: string): (Buffer | string)[] {
  const parsed = JSON.parse(text);
  return [
    Buffer.from([0xff]),
    "{",
    text.replace('"version":', '"versi\\u006fn":"kit-prescan-coverage/v1","version":'),
    JSON.stringify({ ...parsed, version: "kit-prescan-coverage/v2" }),
    JSON.stringify({ ...parsed, scanner: "other" }),
    JSON.stringify({ ...parsed, unknown: true }),
    JSON.stringify({ ...parsed, generationSha256: "A".repeat(64) }),
    JSON.stringify({ ...parsed, reportSha256: "a".repeat(63) }),
    JSON.stringify({ ...parsed, observedAt: undefined }),
    JSON.stringify({ ...parsed, observedAt: "2026-02-30T10:00:00.123Z" }),
    JSON.stringify({ ...parsed, observedAt: "2026-11-27T10:00:00Z" }),
    JSON.stringify({ ...parsed, startedAt: undefined }),
    JSON.stringify({ ...parsed, startedAt: "2026-11-27T09:59:54Z" }),
    JSON.stringify({ ...parsed, startedAt: afterObservation }),
    JSON.stringify({ ...parsed, witnesses: [] }),
    JSON.stringify({ ...parsed, witnesses: [witnesses[0], witnesses[0]] }),
    JSON.stringify({ ...parsed, witnesses: [{ ...witnesses[0], repo: "\u0000" }] }),
    JSON.stringify({ ...parsed, witnesses: [{ ...witnesses[0], missing: true }] }),
    JSON.stringify({ ...parsed, witnesses: [{ ...witnesses[0], history: undefined }] }),
    JSON.stringify({ ...parsed, witnesses: [{ ...witnesses[0], scope: "a".repeat(64) + "\n" }] }),
  ];
}

describe("prescan coverage companion reads", () => {
  it("rejects ambiguous, invalid and unsupported companion documents", async (t) => {
    const path = await reportFile(t);
    assert.ok(await writePrescanReportPair(path, jsonl, witnesses, observedAt));
    const sidecar = `${path}.coverage.json`;
    for (const invalid of malformedVariants(await readFile(sidecar, "utf8"))) {
      await writeFile(sidecar, invalid);
      assert.deepEqual(await readPrescanReportPair(path), {
        bytes: Buffer.from(jsonl),
        coverageStatus: "malformed",
      });
    }
  });

  it("checks exact bytes and detects an unchanged byte sequence with newer metadata", async (t) => {
    const path = await reportFile(t);
    assert.ok(await writePrescanReportPair(path, jsonl, witnesses, observedAt));
    await utimes(path, new Date(0), new Date(0));
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: Buffer.from(jsonl),
      coverageStatus: "stale",
    });
    const changed = Buffer.from(jsonl.replace("café", "cafe"));
    await writeFile(path, changed);
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: changed,
      coverageStatus: "mismatched",
    });
  });

  it("does not take credit for oversized companion files", async (t) => {
    const path = await reportFile(t);
    await writeFile(path, jsonl);
    await writeFile(`${path}.coverage.json`, Buffer.alloc(1024 * 1024 + 1));
    assert.deepEqual(await readPrescanReportPair(path), {
      bytes: Buffer.from(jsonl),
      coverageStatus: "unavailable",
    });
  });

  it("returns a clear error for a legacy report above the read limit", async (t) => {
    const path = await reportFile(t);
    await writeFile(path, "");
    await truncate(path, 64 * 1024 * 1024 + 1);
    await assert.rejects(readPrescanReportPair(path), /exceeds the 64 MiB read limit/);
  });
});

describe("prescan coverage report identity", () => {
  it("does not credit a companion when the filesystem cannot identify the report", async (t) => {
    const path = await reportFile(t);
    assert.ok(await writePrescanReportPair(path, jsonl, witnesses, observedAt));
    const noIdentity = await lstat(path, { bigint: true });
    noIdentity.ino = 0n;
    const spy = t.mock.method(fs, "lstat", async () => noIdentity);
    syncBuiltinESMExports();
    try {
      assert.deepEqual(await readPrescanReportPair(path), {
        bytes: Buffer.from(jsonl),
        coverageStatus: "stale",
      });
      assert.equal(spy.mock.callCount(), 1);
    } finally {
      spy.mock.restore();
      syncBuiltinESMExports();
    }
  });

  it(
    "reads findings without crediting symlinked reports or companions",
    {
      skip:
        process.platform === "win32" && "File symlinks need developer mode or privilege on Windows",
    },
    async (t) => {
      const path = await reportFile(t);
      assert.ok(await writePrescanReportPair(path, jsonl, witnesses, observedAt));
      const alias = `${path}.alias`;
      await symlink(path, alias);
      await copyFile(`${path}.coverage.json`, `${alias}.coverage.json`);
      const bytes = Buffer.from(jsonl);
      assert.deepEqual(await readPrescanReportPair(alias), { bytes, coverageStatus: "stale" });

      const other = `${path}.other`;
      await writeFile(other, bytes);
      await symlink(`${path}.coverage.json`, `${other}.coverage.json`);
      assert.deepEqual(await readPrescanReportPair(other), {
        bytes,
        coverageStatus: "unavailable",
      });
    },
  );
});
