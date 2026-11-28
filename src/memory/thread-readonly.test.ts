import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { it } from "node:test";
import { createCliContractFixture } from "../cli-contract.test-support.js";
import { identityOf, sameIdentity } from "../utils/same-file.js";
import { openMemoryDb, upsertSession } from "./db.js";
import { saveThread } from "./threads.js";

function bookmarkFixture() {
  const fixture = createCliContractFixture();
  const { KIT_MEMORY_DB: path } = fixture.env;
  assert.ok(path);
  return { ...fixture, path };
}

it("listing or resolving a bookmark never creates an absent memory store", (t) => {
  const fixture = bookmarkFixture();
  t.after(() => fixture.cleanup());
  const before = fixture.snapshot();
  for (const mode of [[], ["--read-only"]]) {
    const list = fixture.run([...mode, "memory", "threads", "--json"]);
    assert.equal(list.status, 0, list.stderr);
    assert.deepEqual(JSON.parse(list.stdout), []);
    const missing = fixture.run([...mode, "memory", "resume", "missing"]);
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /no saved copilot/);
    assert.deepEqual(fixture.snapshot(), before);
  }
});

function seedBookmarksWithoutAlias(
  path: string,
  project: string,
  unrelated: string,
  version: 9 | 17,
): void {
  const db = new DatabaseSync(path);
  try {
    db.exec(`
      CREATE TABLE schema_meta (version INTEGER NOT NULL);
      CREATE TABLE sessions (session_id TEXT UNIQUE NOT NULL, harness TEXT);
      CREATE TABLE saved_threads (name TEXT PRIMARY KEY, session_id TEXT NOT NULL,
        summary TEXT, project_path TEXT, saved_at TEXT);
      CREATE TABLE pending_actions (claim_owner TEXT);
      CREATE TABLE memory_projects (project_id TEXT, project_path TEXT);
      INSERT INTO sessions VALUES ('codex-session', 'codex');
    `);
    db.prepare("INSERT INTO schema_meta VALUES (?)").run(version);
    const note = db.prepare("INSERT INTO saved_threads VALUES (?, 'codex-session', NULL, ?, ?)");
    note.run("local", project, "2026-01-01");
    note.run("unrelated", unrelated, "2026-01-02");
    note.run("unknown", null, "2026-01-03");
  } finally {
    db.close();
  }
}

it("reads a legacy bookmark's original worktree and keeps scoped resume narrow", (t) => {
  const fixture = bookmarkFixture();
  t.after(() => fixture.cleanup());
  seedBookmarksWithoutAlias(fixture.path, fixture.cwd, join(fixture.root, "unrelated"), 9);
  const before = fixture.snapshot();
  const list = fixture.run(["memory", "threads", "--json"]);
  assert.equal(list.status, 0, list.stderr);
  const rows = JSON.parse(list.stdout);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].name, "local");
  assert.equal(rows[0].project_path, fixture.cwd);
  const global = fixture.run(["memory", "threads", "--global", "--json"]);
  assert.equal(global.status, 0, global.stderr);
  assert.equal(JSON.parse(global.stdout).length, 3);
  for (const ref of ["local", "1"]) {
    const resume = fixture.run(["--read-only", "memory", "resume", ref]);
    assert.equal(resume.status, 0, resume.stderr);
    assert.ok(resume.stdout.includes(`Recorded worktree: ${fixture.cwd}`));
    assert.match(resume.stdout, /codex resume codex-session/);
  }
  for (const ref of ["unknown", "unrelated"]) {
    const scoped = fixture.run(["memory", "resume", ref]);
    assert.equal(scoped.status, 1, scoped.stderr);
    assert.doesNotMatch(scoped.stdout, /codex resume/);
  }
  assert.deepEqual(fixture.snapshot(), before);
});

it("reports a modern store with no recall alias as unreadable without migrating it", (t) => {
  const fixture = bookmarkFixture();
  t.after(() => fixture.cleanup());
  seedBookmarksWithoutAlias(fixture.path, fixture.cwd, join(fixture.root, "unrelated"), 17);
  const before = fixture.snapshot();
  const list = fixture.run(["--read-only", "memory", "threads", "--json"]);
  assert.equal(list.status, 1, list.stderr);
  assert.match(list.stderr, /Saved bookmark recall scope is missing/);
  assert.doesNotMatch(list.stdout, /\[\]/);
  assert.deepEqual(fixture.snapshot(), before);
});

it("reads committed bookmarks in a live WAL without changing the database payload", (t) => {
  const fixture = bookmarkFixture();
  t.after(() => fixture.cleanup());
  const { path, cwd } = fixture;
  const writer = openMemoryDb(path);
  try {
    writer.exec("PRAGMA wal_autocheckpoint = 0; PRAGMA wal_checkpoint(TRUNCATE)");
    const primary = readFileSync(path);
    const reader = new DatabaseSync(path, { readOnly: true });
    try {
      reader.exec("BEGIN; SELECT * FROM saved_threads");
      upsertSession(writer, { sessionId: "live-session", harness: "codex" });
      saveThread(writer, { name: "fresh", sessionId: "live-session", projectPath: cwd });
      const walPath = `${path}-wal`;
      const wal = readFileSync(walPath);
      assert.ok(wal.length > 0);
      assert.deepEqual(readFileSync(path), primary);
      assert.equal(reader.prepare("SELECT COUNT(*) AS n FROM saved_threads").get()?.n, 0);
      const sidecars = [walPath, `${path}-shm`].map((file) => ({ file, id: identityOf(file) }));
      const list = fixture.run(["--read-only", "memory", "threads", "--json"]);
      assert.equal(list.status, 0, list.stderr);
      assert.equal(JSON.parse(list.stdout)[0].name, "fresh");
      const resume = fixture.run(["memory", "resume", "fresh"]);
      assert.equal(resume.status, 0, resume.stderr);
      assert.match(resume.stdout, /codex resume live-session/);
      assert.deepEqual(readFileSync(path), primary);
      assert.deepEqual(readFileSync(walPath), wal);
      for (const { file, id } of sidecars) assert.ok(sameIdentity(id, identityOf(file)));
    } finally {
      reader.close();
    }
  } finally {
    writer.close();
  }
});
