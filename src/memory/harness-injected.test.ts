import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openMemoryDb } from "./db.js";
import { indexClineSessions, isClineEnvironmentDetails } from "./cline.js";
import { indexOpenCodeSessions } from "./opencode.js";
import { indexGeminiSessions, isGeminiSessionContext } from "./gemini.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

// Cline, OpenCode and Gemini CLI also write text the harness made up as user-role records,
// and kit stored it as the person's own words (the session pickup prints it as "you: …"):
//  - Cline appends an `<environment_details>` text block to every user message
//    (cline/cline apps/vscode/src/core/task/index.ts, v3.89.2, lines 2605-2632 and 3765).
//  - OpenCode marks the text parts it adds to a user message (file contents, "The following tool
//    was executed by the user", compaction follow-ups) with `synthetic: true`
//    (sst/opencode packages/opencode/src/session/prompt.ts, v1.17.9).
//  - Gemini CLI opens every chat with a user turn "<session_context> This is the Gemini CLI. We
//    are setting up the context for our chat. …", and `/chat save` writes it into the checkpoint
//    (google-gemini/gemini-cli packages/core/src/utils/environmentContext.ts).

const ENV_DETAILS =
  "<environment_details>\n# Current Time\n12/15/2026\n\n# Current Mode\nACT MODE\n</environment_details>";
const GEMINI_CONTEXT =
  "<session_context>\nThis is the Gemini CLI. We are setting up the context for our chat.\nToday's date is Tuesday, December 15, 2026.\nMy operating system is: linux\n</session_context>";

function contents(db: ReturnType<typeof openMemoryDb>): string[] {
  const rows = db.prepare("SELECT content FROM messages WHERE role = 'user' ORDER BY uuid").all();
  return (rows as Array<{ content: string }>).map((r) => r.content);
}

function writeClineFixture(tmp: string): void {
  const task = join(tmp, "cline", "tasks", "1765790000000");
  mkdirSync(task, { recursive: true });
  writeFileSync(
    join(task, "api_conversation_history.json"),
    JSON.stringify([
      {
        role: "user",
        content: [
          { type: "text", text: "<task>\nrename the flag\n</task>" },
          { type: "text", text: ENV_DETAILS },
        ],
      },
      { role: "user", content: [{ type: "text", text: ENV_DETAILS }] },
    ]),
  );
}

function writeOpenCodeFixture(tmp: string): void {
  const storage = join(tmp, "opencode", "storage");
  mkdirSync(join(storage, "message", "ses_1"), { recursive: true });
  mkdirSync(join(storage, "part", "msg_1"), { recursive: true });
  writeFileSync(
    join(storage, "message", "ses_1", "msg_1.json"),
    JSON.stringify({ id: "msg_1", sessionID: "ses_1", role: "user" }),
  );
  const part = (id: string, text: string, synthetic?: boolean) =>
    writeFileSync(
      join(storage, "part", "msg_1", `${id}.json`),
      JSON.stringify({ id, messageID: "msg_1", type: "text", text, synthetic }),
    );
  part("prt_1", "explain this file");
  part("prt_2", 'Called the Read tool with the following input: {"filePath":"a.ts"}', true);
  part("prt_3", "export const secretPlan = 1;", true);
}

function writeGeminiFixture(tmp: string): void {
  const proj = join(tmp, "gemini", "tmp", "abc123");
  mkdirSync(proj, { recursive: true });
  writeFileSync(
    join(proj, "checkpoint-work.json"),
    JSON.stringify({
      history: [
        { role: "user", parts: [{ text: GEMINI_CONTEXT }] },
        { role: "model", parts: [{ text: "Got it. Thanks for the context!" }] },
        { role: "user", parts: [{ text: "add a test" }] },
      ],
    }),
  );
}

describe("injected user-role text from other harnesses", () => {
  let tmp: string;
  const prev = {
    cline: process.env.KIT_CLINE_DIR,
    opencode: process.env.KIT_OPENCODE_DIR,
    gemini: process.env.KIT_GEMINI_DIR,
  };

  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-harness-inj-"));
    writeClineFixture(tmp);
    writeOpenCodeFixture(tmp);
    writeGeminiFixture(tmp);
    process.env.KIT_CLINE_DIR = join(tmp, "cline");
    process.env.KIT_OPENCODE_DIR = join(tmp, "opencode");
    process.env.KIT_GEMINI_DIR = join(tmp, "gemini");
  });

  after(() => {
    for (const [key, value] of [
      ["KIT_CLINE_DIR", prev.cline],
      ["KIT_OPENCODE_DIR", prev.opencode],
      ["KIT_GEMINI_DIR", prev.gemini],
    ] as const) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmTemp(tmp);
  });

  it("Cline: keeps the task, drops the environment_details block", () => {
    const db = openMemoryDb(":memory:");
    indexClineSessions(db);
    assert.deepEqual(contents(db), ["<task>\nrename the flag\n</task>"]);
    db.close();
  });

  it("OpenCode: keeps what the person typed, drops synthetic parts", () => {
    const db = openMemoryDb(":memory:");
    indexOpenCodeSessions(db);
    assert.deepEqual(contents(db), ["explain this file"]);
    db.close();
  });

  it("Gemini: drops the session-context turn from a saved checkpoint", () => {
    const db = openMemoryDb(":memory:");
    indexGeminiSessions(db);
    assert.deepEqual(contents(db), ["add a test"]);
    db.close();
  });

  it("matches the markers strictly, so a prompt that quotes them is still indexed", () => {
    assert.equal(isClineEnvironmentDetails(`  ${ENV_DETAILS}\n`), true);
    assert.equal(isClineEnvironmentDetails("why is <environment_details> so long?"), false);
    assert.equal(isGeminiSessionContext(GEMINI_CONTEXT), true);
    assert.equal(
      isGeminiSessionContext("This is the Gemini CLI. We are setting up the context for our chat."),
      true,
    );
    assert.equal(isGeminiSessionContext("why does it say This is the Gemini CLI?"), false);
  });
});
