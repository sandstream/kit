import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { appOf, countWaiting, listWaiting, readTurnEnd, recordWaiting } from "./waiting.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NOW = new Date("2026-12-26T12:00:00Z");
const at = (minutes: number) => new Date(NOW.getTime() + minutes * 60_000);

describe("what the end of a turn asks", () => {
  const CASES: [name: string, message: string, expected: unknown][] = [
    [
      "the needs line",
      "Two options.\nneeds: decision — round the price?",
      { kind: "decision", text: "round the price?" },
    ],
    [
      "a needs line without text",
      "Done. Which registry?\nneeds: answer",
      { kind: "answer", text: "Which registry?" },
    ],
    ["needs: none", "All done.\nneeds: none", null],
    [
      "a question without the line",
      "Built it.\n\nOne thing: should I push?",
      { kind: "answer", text: "should I push?" },
    ],
    ["no question", "Built it.\nTests pass.", { kind: "done", text: "Built it." }],
  ];
  for (const [name, message, expected] of CASES)
    it(`reads ${name}`, () => assert.deepEqual(readTurnEnd(message), expected));
});

describe("the list of sessions that wait", () => {
  let root = "";
  const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "kit-waiting-"));
    process.env.HOME = process.env.USERPROFILE = root;
    assert.equal(homedir(), root);
  });
  afterEach(() => {
    for (const [key, value] of Object.entries(saved))
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    rmTemp(root);
  });
  const event = (session_id: string, more: object, minutes = 0) =>
    recordWaiting("claude", { session_id, cwd: "/work/shop", ...more }, at(minutes), {});
  const stop = (id: string, text: string, minutes = 0) =>
    event(id, { hook_event_name: "Stop", last_assistant_message: text }, minutes);
  const notice = (id: string, notification_type: string, more = {}) =>
    event(id, { hook_event_name: "Notification", notification_type, message: "m", ...more }, 0.1);
  const listed = () => listWaiting(at(5)).map((e) => `${e.session} ${e.kind}`);

  it("puts a permission first, then decisions, then the longest wait", () => {
    stop("late", "Push?", 2);
    stop("early", "Push?", 1);
    stop("idle", "All built.");
    stop("choose", "x\nneeds: decision — A or B");
    notice("allow", "permission_prompt");
    assert.deepEqual(listed(), [
      "allow permission",
      "choose decision",
      "early answer",
      "late answer",
      "idle done",
    ]);
    assert.equal(readdirSync(join(root, ".kit", "waiting")).length, 5);
  });

  it("forgets a session when the person answers, says none, or clears it", () => {
    for (const id of ["a", "b", "c", "d"]) stop(id, "Push?");
    event("a", { hook_event_name: "UserPromptSubmit", prompt: "yes" });
    stop("b", "ok\nneeds: none");
    event("c", { hook_event_name: "SessionEnd", reason: "clear" });
    event("d", { hook_event_name: "SessionEnd", reason: "prompt_input_exit" });
    assert.deepEqual(listed(), ["d answer"], "a closed window can be resumed");
  });

  it("keeps the question over the idle notice, and ignores subagents and odd input", () => {
    stop("a", "Push?");
    notice("a", "idle_prompt");
    notice("b", "idle_prompt");
    notice("c", "auth_success");
    notice("d", "permission_prompt", { agent_id: "sub" });
    notice("../../x", "permission_prompt");
    recordWaiting("claude", undefined);
    assert.equal(listWaiting(at(5))[0].text, "Push?");
    assert.deepEqual(listed(), ["a answer", "b answer"]);
  });

  it("drops an answered permission and an old entry, and skips a broken file", () => {
    const transcript_path = join(root, "t.jsonl");
    writeFileSync(transcript_path, "{}");
    utimesSync(transcript_path, NOW, NOW);
    notice("a", "permission_prompt", { transcript_path });
    assert.deepEqual(listed(), ["a permission"]);
    utimesSync(transcript_path, at(1), at(1));
    stop("b", "Finished.");
    writeFileSync(join(root, ".kit", "waiting", "claude-x.json"), "{");
    assert.deepEqual(listed(), ["b done"]);
    assert.deepEqual(listWaiting(at(3 * 24 * 60)), []);
    assert.equal(countWaiting(), 0);
  });

  it("masks a secret before it is saved", () => {
    const token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
    stop("a", `Use ${token} for the push?`);
    const [file] = readdirSync(join(root, ".kit", "waiting"));
    assert.ok(!readFileSync(join(root, ".kit", "waiting", file), "utf8").includes(token));
  });
});

it("names the program the session runs in", () => {
  assert.equal(appOf({ TERM_PROGRAM: "vscode" }), "VS Code");
  assert.equal(appOf({ TERM_PROGRAM: "vscode", CURSOR_TRACE_ID: "1" }), "Cursor");
  assert.equal(appOf({ TERM_PROGRAM: "other" }), undefined);
});
