import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openMemoryDb } from "./db.js";
import { indexCodexSessions, isCodexInjectedUserText } from "./codex.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

// Codex sends the AGENTS.md files it loaded, and an <environment_context> block, as user-role
// messages. kit stored them as the person's own words, so the session pickup showed
// "you: # AGENTS.md instructions for /repo <INSTRUCTIONS> …" as the latest thing said.

const AGENTS = "# AGENTS.md instructions for /repo\n\n<INSTRUCTIONS>\nBe terse.\n</INSTRUCTIONS>";
const ENV = "<environment_context>\n  <cwd>/repo</cwd>\n</environment_context>";

const userLine = (ts: string, text: string): string =>
  JSON.stringify({
    timestamp: ts,
    type: "response_item",
    payload: { type: "message", role: "user", content: [{ type: "input_text", text }] },
  });

describe("Codex injected user text", () => {
  let tmp: string;
  const prev = process.env.KIT_CODEX_DIR;

  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-codex-inj-"));
    const dir = join(tmp, "sessions", "2026", "12", "01");
    mkdirSync(dir, { recursive: true });
    const lines = [
      JSON.stringify({
        timestamp: "2026-12-01T09:28:00Z",
        type: "session_meta",
        payload: { id: "sess-inj", cwd: "/repo" },
      }),
      userLine("2026-12-01T09:28:01Z", AGENTS),
      userLine("2026-12-01T09:28:02Z", ENV),
      userLine("2026-12-01T09:28:03Z", "hej"),
    ].join("\n");
    writeFileSync(join(dir, "rollout-2026-12-01T09-28-00-sess-inj.jsonl"), lines);
    process.env.KIT_CODEX_DIR = tmp;
  });

  after(() => {
    if (prev === undefined) delete process.env.KIT_CODEX_DIR;
    else process.env.KIT_CODEX_DIR = prev;
    rmTemp(tmp);
  });

  it("indexes only what the person wrote, at the position it had in the rollout", () => {
    const db = openMemoryDb(":memory:");
    assert.equal(indexCodexSessions(db).messages, 1);
    const rows = db.prepare("SELECT uuid, content FROM messages").all() as Array<{
      uuid: string;
      content: string;
    }>;
    // The skipped lines still count, so ids of already-indexed rollouts do not shift.
    assert.deepEqual(
      rows.map((r) => [r.uuid, r.content]),
      [["codex:sess-inj:2", "hej"]],
    );
    db.close();
  });

  it("matches only the exact injected shapes", () => {
    assert.equal(isCodexInjectedUserText(AGENTS), true);
    assert.equal(isCodexInjectedUserText(`  ${ENV}\n`), true);
    assert.equal(isCodexInjectedUserText("<user_instructions>x</user_instructions>"), true);
    assert.equal(isCodexInjectedUserText("can you update AGENTS.md instructions?"), false);
    assert.equal(isCodexInjectedUserText("# AGENTS.md instructions for /repo, no block"), false);
    assert.equal(isCodexInjectedUserText("<environment_context> and then my question"), false);
  });
});
