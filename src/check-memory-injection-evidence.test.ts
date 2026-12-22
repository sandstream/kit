import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { it, type TestContext } from "node:test";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { checkMemoryInjection, gateStatus } from "./check-security.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext, rows: readonly (readonly [bigint, string, number])[]) {
  const root = mkdtempSync(join(tmpdir(), "kit-memory-check-evidence-"));
  t.after(() => rmTemp(root));
  const dbPath = join(root, "fixture.db");
  const db = new DatabaseSync(dbPath);
  try {
    db.exec("CREATE TABLE messages (id INTEGER PRIMARY KEY, content TEXT, quarantined INTEGER)");
    const insert = db.prepare("INSERT INTO messages VALUES (?, ?, ?)");
    insert.setReadBigInts(true);
    for (const [id, content, quarantined] of rows) insert.run(id, content, quarantined);
  } finally {
    db.close();
  }
  return { root, dbPath };
}

const high = (label: string) => ({ label, confidence: "high" as const });

it("reports one source per positively detected recallable row, with exact SQLite IDs", async (t) => {
  const { dbPath, root } = fixture(t, [
    [41n, "ordinary fixture alpha", 0],
    [42n, "ordinary fixture quiet", 0],
    [43n, "ordinary fixture quarantined", 1],
    [44n, "", 0],
    [9223372036854775806n, "ordinary fixture omega", 0],
  ]);
  const observed: string[] = [];
  const finding = await checkMemoryInjection({
    dbPath,
    detect: (text) => {
      observed.push(text);
      if (text.endsWith("alpha"))
        return [high("zero-width-char"), high("bidi-control"), high("zero-width-char")];
      if (text.endsWith("omega")) return [high("hidden-format-char")];
      return [{ label: "homoglyph-trigger", confidence: "heuristic" }];
    },
  });
  assert.deepEqual(observed, [
    "ordinary fixture alpha",
    "ordinary fixture quiet",
    "ordinary fixture omega",
  ]);
  assert.equal(finding.status, "warn");
  assert.equal(finding.hasFindings, true);
  assert.equal(finding.expectedReportedFindingCount, 2);
  assert.equal(gateStatus(checkFindingEvidence(finding)), "warn");
  assert.match(finding.detail, /2 non-quarantined.*\(messages#41\)/);
  assert.deepEqual(finding.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "missing",
        reported: [
          { pattern: "messages#41.content" },
          { pattern: "zero-width-char" },
          { pattern: "bidi-control" },
        ],
      },
    },
    {
      severity: "high",
      evidence: {
        status: "missing",
        reported: [
          { pattern: "messages#9223372036854775806.content" },
          { pattern: "hidden-format-char" },
        ],
      },
    },
  ]);
  assert.doesNotMatch(JSON.stringify(finding), /ordinary fixture/);
  assert.equal(JSON.stringify(finding).includes(root), false);
});

it("keeps verified labels beside an unknown detector label and marks coverage incomplete", async (t) => {
  const { dbPath } = fixture(t, [
    [1n, "unlisted-metadata", 0],
    [2n, "ordinary control", 0],
  ]);
  const result = checkFindingEvidence(
    await checkMemoryInjection({
      dbPath,
      detect: (text) =>
        text === "unlisted-metadata"
          ? [high("zero-width-char"), high(text)]
          : [high("bidi-control")],
    }),
  );
  assert.equal(result.status, "warn");
  assert.equal(result.hasFindings, true);
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.didNotRun, true);
  assert.equal(result.evidenceStatus, "partial");
  assert.equal(result.findingSources?.length, 2);
  assert.deepEqual(
    result.findingSources?.map(({ evidence }) => evidence),
    [
      {
        status: "invalid",
        reported: [{ pattern: "messages#1.content" }, { pattern: "zero-width-char" }],
      },
      {
        status: "missing",
        reported: [{ pattern: "messages#2.content" }, { pattern: "bidi-control" }],
      },
    ],
  );
  assert.doesNotMatch(JSON.stringify(result), /unlisted-metadata|ordinary control/);
});

it("keeps absent, empty, clean and unreadable fixture outcomes honest", async (t) => {
  const { root, dbPath } = fixture(t, [[10n, "ordinary note", 1]]);
  const detect = () => [];
  assert.equal(
    (await checkMemoryInjection({ dbPath: join(root, "absent.db"), detect })).status,
    "skip",
  );
  assert.equal((await checkMemoryInjection({ dbPath, detect })).status, "skip");
  // As another kit process leaves it between making the file and committing its tables.
  const creating = join(root, "creating.db");
  const starting = new DatabaseSync(creating);
  try {
    starting.exec("PRAGMA journal_mode = WAL");
    assert.equal((await checkMemoryInjection({ dbPath: creating, detect })).status, "skip");
    starting.exec("BEGIN IMMEDIATE; CREATE TABLE messages (id INTEGER PRIMARY KEY, content TEXT)");
    assert.equal((await checkMemoryInjection({ dbPath: creating, detect })).status, "skip");
  } finally {
    starting.close();
  }
  const db = new DatabaseSync(dbPath);
  try {
    db.exec("UPDATE messages SET quarantined = 0");
    assert.equal((await checkMemoryInjection({ dbPath, detect })).status, "pass");
    db.exec("DROP TABLE messages");
  } finally {
    db.close();
  }
  const unreadable = await checkMemoryInjection({ dbPath, detect });
  assert.equal(unreadable.status, "warn");
  assert.equal(unreadable.didNotRun, true);
  assert.equal(unreadable.findingSources, undefined);
});

it("keeps only the verified detector label when a declared column shadows the SQLite row ID", async (t) => {
  const { dbPath } = fixture(t, []);
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(
      "DROP TABLE messages; CREATE TABLE messages (rowid INTEGER, content TEXT, quarantined INTEGER)",
    );
    db.prepare("INSERT INTO messages VALUES (?, ?, ?)").run(902, "ordinary note", 0);
  } finally {
    db.close();
  }
  const result = await checkMemoryInjection({ dbPath, detect: () => [high("bidi-control")] });
  assert.equal(result.status, "warn");
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.evidenceStatus, "partial");
  assert.deepEqual(result.findingSources, [
    { severity: "high", evidence: { status: "invalid", reported: [{ pattern: "bidi-control" }] } },
  ]);
  assert.doesNotMatch(JSON.stringify(result), /messages#902|ordinary note/);
});

it("retains a rule when the legacy messages table has no SQLite row ID", async (t) => {
  const { dbPath } = fixture(t, []);
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`DROP TABLE messages;
      CREATE TABLE messages (id INTEGER PRIMARY KEY, content TEXT, quarantined INTEGER)
      WITHOUT ROWID`);
    db.prepare("INSERT INTO messages VALUES (?, ?, ?)").run(602, "ordinary note", 0);
  } finally {
    db.close();
  }
  const result = await checkMemoryInjection({ dbPath, detect: () => [high("bidi-control")] });
  assert.equal(result.status, "warn");
  assert.equal(result.hasFindings, true);
  assert.equal(result.scanIncomplete, true);
  assert.deepEqual(result.findingSources, [
    { severity: "high", evidence: { status: "invalid", reported: [{ pattern: "bidi-control" }] } },
  ]);
  assert.doesNotMatch(JSON.stringify(result), /messages#602|ordinary note/);
});

it("keeps confirmed findings on both sides of a row that cannot be inspected", async (t) => {
  const { dbPath } = fixture(t, [
    [10n, "ordinary first note", 0],
    [30n, "ordinary last note", 0],
  ]);
  const db = new DatabaseSync(dbPath);
  try {
    db.prepare("INSERT INTO messages VALUES (?, ?, ?)").run(20, Buffer.from([1]), 0);
  } finally {
    db.close();
  }
  const result = checkFindingEvidence(
    await checkMemoryInjection({ dbPath, detect: () => [high("bidi-control")] }),
  );
  assert.equal(result.status, "warn");
  assert.equal(result.hasFindings, true);
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.evidenceStatus, "partial");
  assert.equal(gateStatus(result), "fail");
  assert.deepEqual(
    result.findingSources?.map(({ evidence }) => evidence.reported?.[0]?.pattern),
    ["messages#10.content", "messages#30.content"],
  );
  assert.doesNotMatch(JSON.stringify(result), /ordinary (first|last) note/);
});
