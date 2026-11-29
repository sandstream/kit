import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { pathToFileURL } from "node:url";
import { insertMessage, openMemoryDb, openMemoryDbReadOnly, upsertSession } from "./db.js";
import { fixture } from "./pal-cli.test-support.js";

const localMessage = { uuid: "local-sample", content: "The local display uses blue tiles." };
const incomingMessage = {
  uuid: "incoming-sample",
  content: "The catalog describes ceramic tiles.",
};

function seedMessage(path: string, cwd: string, message: typeof localMessage): void {
  const db = openMemoryDb(path);
  try {
    const sessionId = `${message.uuid}-session`;
    upsertSession(db, { sessionId, harness: "codex" });
    assert.equal(
      insertMessage(db, { ...message, sessionId, cwd, type: "assistant", role: "assistant" }),
      true,
    );
  } finally {
    db.close();
  }
}

function readMessages(path: string): unknown[] {
  const db = openMemoryDbReadOnly(path);
  try {
    return db
      .prepare("SELECT uuid, content, cwd, recall_cwd FROM messages ORDER BY uuid")
      .all()
      .map((row) => ({ ...row }));
  } finally {
    db.close();
  }
}

async function importFixture(t: TestContext) {
  const env: NodeJS.ProcessEnv = { KIT_AIRGAP: "1", KIT_MEMORY_ALLOW_UNSAFE: "0", NO_COLOR: "1" };
  const local = await fixture(t, "raw-memory-import-fixture", env);
  const home = join(local.root, "home");
  const origin = join(local.root, "sender-project");
  mkdirSync(home);
  mkdirSync(origin);
  env.HOME = home;
  env.USERPROFILE = home;
  const source = join(local.root, "sender.db");
  seedMessage(local.dbPath, local.root, localMessage);
  seedMessage(source, origin, incomingMessage);
  return { ...local, env, origin, source };
}

const SCANNER_PRELOAD = String.raw`
import { appendFileSync, realpathSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

const prepare = DatabaseSync.prototype.prepare;
const source = realpathSync(process.env.KIT_TEST_RAW_MEMORY_SOURCE);
let advanced = false;
DatabaseSync.prototype.prepare = function (sql) {
  const richRead = sql === "SELECT id, content, cwd AS __project FROM messages";
  const fallbackRead = sql === "SELECT id AS __id, content FROM messages";
  if (richRead || fallbackRead) {
    const main = prepare.call(this, "PRAGMA database_list").all().find((row) => row.name === "main");
    if (main?.file && realpathSync(main.file) === source) {
      if (process.env.KIT_TEST_RAW_MEMORY_MODE === "advance") {
        const statement = prepare.call(this, sql);
        if (!richRead || advanced) return statement;
        const read = statement.all.bind(statement);
        Object.defineProperty(statement, "all", {
          value: () => {
            const rows = read();
            advanced = true;
            const writer = new DatabaseSync(source);
            try {
              writer.exec("PRAGMA busy_timeout = 1000");
              writer.prepare(
                "INSERT INTO saved_threads (name, session_id, summary) VALUES (?, ?, ?)",
              ).run("later-fixture", "incoming-sample-session", "An ordinary catalog note.");
            } finally {
              writer.close();
            }
            appendFileSync(process.env.KIT_TEST_RAW_MEMORY_WITNESS, "committed\n");
            return rows;
          },
        });
        return statement;
      }
      appendFileSync(process.env.KIT_TEST_RAW_MEMORY_WITNESS, richRead ? "rich\n" : "fallback\n");
      throw new Error("fixture scanner cannot read message text");
    }
  }
  return prepare.call(this, sql);
};
`;

function instrumentScanner(
  local: Awaited<ReturnType<typeof importFixture>>,
  mode: "fail" | "advance",
): string {
  const preload = join(local.root, "scanner-fixture.mjs");
  const witness = join(local.root, "scanner-witness.txt");
  writeFileSync(preload, SCANNER_PRELOAD);
  local.env.NODE_OPTIONS = `--import=${pathToFileURL(preload).href}`;
  local.env.KIT_TEST_RAW_MEMORY_SOURCE = local.source;
  local.env.KIT_TEST_RAW_MEMORY_WITNESS = witness;
  local.env.KIT_TEST_RAW_MEMORY_MODE = mode;
  return witness;
}

for (const verb of ["merge", "sync"] as const) {
  it(`raw memory ${verb} imports clean data and preserves recorded origin on repeat`, async (t) => {
    const local = await importFixture(t);
    const before = readMessages(local.dbPath);
    const sourceBytes = readFileSync(local.source);
    const map = join(local.root, "project-map.json");
    writeFileSync(map, JSON.stringify([{ from: local.origin, to: local.root }]));

    const output = await local.memory(verb, local.source, "--project-map", map);
    assert.match(output, verb === "merge" ? /merged .*1 messages/ : /synced .*1 messages/);
    const imported = [{ ...incomingMessage, cwd: local.origin, recall_cwd: local.root }, ...before];
    assert.deepEqual(readMessages(local.dbPath), imported);
    const repeat = await local.memory(verb, local.source, "--project-map", map);
    assert.match(repeat, /already (?:contained|in sync)/);
    assert.deepEqual(readMessages(local.dbPath), imported);
    assert.deepEqual(readFileSync(local.source), sourceBytes);
  });

  it(`raw memory ${verb} refuses an unavailable scanner and preserves the receiver`, async (t) => {
    const local = await importFixture(t);
    const before = readMessages(local.dbPath);
    const sourceBytes = readFileSync(local.source);
    const witness = instrumentScanner(local, "fail");

    await assert.rejects(local.memory(verb, local.source), {
      code: 1,
      stderr: /could not scan the incoming memory store/i,
    });
    assert.equal(readFileSync(witness, "utf8"), "rich\nfallback\n");
    assert.deepEqual(readMessages(local.dbPath), before);
    assert.deepEqual(readFileSync(local.source), sourceBytes);
  });

  it(`raw memory ${verb} applies exactly the source snapshot its scanner inspected`, async (t) => {
    const local = await importFixture(t);
    const witness = instrumentScanner(local, "advance");
    await local.memory(verb, local.source);
    assert.equal(readFileSync(witness, "utf8"), "committed\n");
    local.env.NODE_OPTIONS = "";

    const listing = ["threads", "--global", "--json"];
    assert.deepEqual(JSON.parse(await local.memory(...listing)), []);
    await local.memory(verb, local.source);
    const current = JSON.parse(await local.memory(...listing));
    assert.equal(current.length, 1);
    assert.equal(current[0].name, "later-fixture");
  });
}
