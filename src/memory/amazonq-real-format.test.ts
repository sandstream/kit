/**
 * Amazon Q Developer CLI conversations in the shape the CLI really persists.
 *
 * Source (read as data): aws/amazon-q-developer-cli @ 15cc8f3c,
 * crates/chat-cli/src/cli/chat/message.rs (UserMessage, UserMessageContent, AssistantMessage) and
 * conversation.rs (HistoryEntry). Both enums carry no serde attribute, so serde tags them
 * externally: `content: { Prompt: { prompt } }`, `{ Response: { content } }`. Between persistence
 * landing (99fe1dbc, 2025-05-12) and HistoryEntry (398a011e, 2025-07-22) a history entry was the
 * tuple `[user, assistant]`.
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { openMemoryDb } from "./db.js";
import { indexAmazonQSessions } from "./amazonq.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const injected = {
  additional_context:
    "--- CONTEXT ENTRY BEGIN ---\nsticky rules file mentions kiwi\n--- CONTEXT ENTRY END ---\n\n",
  env_context: {
    env_state: {
      operating_system: "macos",
      current_working_directory: "/Users/me/dev/web/pelican",
      environment_variables: [],
    },
  },
  timestamp: "2026-11-02T10:00:00+01:00",
  images: null,
};

function toolResults(id: string, text: string): unknown[] {
  return [{ tool_use_id: id, content: [{ Text: text }], status: "Error" }];
}

const toolUse = { id: "t1", name: "fs_read", orig_name: "fs_read", args: {}, orig_args: {} };

const history = [
  {
    user: { ...injected, content: { Prompt: { prompt: "how do we rotate the walrus token" } } },
    assistant: { Response: { message_id: "m1", content: "rotate it through the vault" } },
    request_metadata: null,
  },
  {
    user: {
      ...injected,
      content: { ToolUseResults: { tool_use_results: toolResults("t1", "tool output gannet") } },
    },
    assistant: {
      ToolUse: { message_id: "m2", content: "reading the config", tool_uses: [toolUse] },
    },
    request_metadata: null,
  },
  {
    user: {
      ...injected,
      content: {
        CancelledToolUses: {
          prompt: "stop and use the staging vault",
          tool_use_results: toolResults("t2", "Tool use was cancelled by the user"),
        },
      },
    },
    assistant: { Response: { message_id: "m3", content: "switching to staging" } },
    request_metadata: null,
  },
  {
    user: {
      ...injected,
      content: { CancelledToolUses: { prompt: null, tool_use_results: toolResults("t3", "x") } },
    },
    assistant: { Response: { message_id: null, content: "" } },
    request_metadata: null,
  },
];

const tupleHistory = [
  [
    { ...injected, content: { Prompt: { prompt: "older tuple prompt about otters" } } },
    { Response: { message_id: "o1", content: "older tuple answer" } },
  ],
];

function rows(db: DatabaseSync): { uuid: string; role: string; content: string }[] {
  return db.prepare("SELECT uuid, role, content FROM messages ORDER BY uuid").all() as unknown as {
    uuid: string;
    role: string;
    content: string;
  }[];
}

describe("memory amazon-q parser: the CLI's real persisted format", () => {
  let tmp: string;
  const prev = process.env.KIT_AMAZONQ_DB;

  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-amazonq-real-"));
    const fixture = join(tmp, "data.sqlite3");
    const src = new DatabaseSync(fixture);
    src.exec("CREATE TABLE conversations (key TEXT PRIMARY KEY, value TEXT)");
    const ins = src.prepare("INSERT INTO conversations (key, value) VALUES (?, ?)");
    ins.run(
      "/Users/me/dev/web",
      JSON.stringify({ conversation_id: "c1", history, transcript: [] }),
    );
    ins.run(
      "/Users/me/dev/old",
      JSON.stringify({ conversation_id: "c0", history: tupleHistory, transcript: [] }),
    );
    src.close();
    process.env.KIT_AMAZONQ_DB = fixture;
  });

  after(() => {
    if (prev === undefined) delete process.env.KIT_AMAZONQ_DB;
    else process.env.KIT_AMAZONQ_DB = prev;
    rmTemp(tmp);
  });

  it("stores the typed prompt as role user and the reply as role assistant", () => {
    const db = openMemoryDb(":memory:");
    indexAmazonQSessions(db);
    const all = rows(db);
    const user = all.filter((r) => r.role === "user").map((r) => r.content);
    const assistant = all.filter((r) => r.role === "assistant").map((r) => r.content);
    assert.deepEqual(user.sort(), [
      "how do we rotate the walrus token",
      "older tuple prompt about otters",
      "stop and use the staging vault",
    ]);
    assert.deepEqual(assistant.sort(), [
      "older tuple answer",
      "reading the config",
      "rotate it through the vault",
      "switching to staging",
    ]);
    db.close();
  });

  it("never stores harness-injected context or tool results as the person's words", () => {
    const db = openMemoryDb(":memory:");
    indexAmazonQSessions(db);
    const text = rows(db)
      .map((r) => r.content)
      .join("\n");
    for (const leak of [
      "kiwi",
      "CONTEXT ENTRY",
      "pelican",
      "macos",
      "gannet",
      "cancelled by the user",
    ]) {
      assert.ok(!text.includes(leak), `indexed injected text: ${leak}`);
    }
    db.close();
  });
});
