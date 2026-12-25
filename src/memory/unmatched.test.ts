import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { insertMessage, openMemoryDb, searchMessages, upsertSession } from "./db.js";
import { unmatchedWords } from "./unmatched.js";

describe("the words of a search that no message holds", () => {
  const store = (...messages: string[]) => {
    const db = openMemoryDb(":memory:");
    upsertSession(db, { sessionId: "s", harness: "claude-code", project: "/repo" });
    messages.forEach((content, i) =>
      insertMessage(db, { uuid: `u${i}`, sessionId: "s", type: "user", role: "user", content }),
    );
    return (query: string) => unmatchedWords(db, query, searchMessages(db, query));
  };
  const missing = store("Nobody here wants to run Kafka.", "Why did the test not pass?");

  it("names the telling word when the hits share only the common ones", () => {
    assert.deepEqual(missing("why not a message broker?"), ["message", "broker"]);
  });

  it("names nothing when every word is somewhere, in any case or with punctuation", () => {
    assert.deepEqual(missing('why "kafka"?'), []);
    assert.deepEqual(missing("why didn't we use kafka ??"), ["we", "use"]);
  });

  it("does not name a word that is in the store but not in the hits shown", () => {
    const say = store(...Array.from({ length: 30 }, () => "why why why"), "a long line on Kafka");
    assert.deepEqual(say("why kafka"), []);
  });
});
