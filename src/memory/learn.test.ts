import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { DatabaseSync } from "node:sqlite";
import { openMemoryDb, insertMessage } from "./db.js";
import { learnRecurring, normalizeInstruction, isBoilerplate } from "./learn.js";
import { askedToContinue, isCorrection } from "./learn.js";

describe("memory learn — recurring instruction mining", () => {
  const fresh = () => openMemoryDb(":memory:");
  const seed = (db: DatabaseSync, uuid: string, sessionId: string, content: string) =>
    insertMessage(db, { uuid, sessionId, type: "user", role: "user", content });

  it("normalizeInstruction lowercases, strips punctuation, collapses whitespace", () => {
    assert.equal(normalizeInstruction("  Always use ÅÖÄ!! "), "always use åöä");
    assert.equal(normalizeInstruction("No, don't do that."), "no don t do that");
  });

  it("surfaces a message repeated 3× across sessions; ignores one-offs + short chatter", () => {
    const db = fresh();
    seed(db, "a1", "s1", "always keep code quality high");
    seed(db, "a2", "s2", "Always keep code quality high.");
    seed(db, "a3", "s3", "always keep  code quality high");
    seed(db, "b1", "s1", "a unique one-off request about pricing tiers");
    seed(db, "c1", "s1", "ok"); // < 3 words — skipped
    seed(db, "c2", "s2", "yes please"); // < 3 words — skipped
    const cands = learnRecurring(db);
    assert.equal(cands.length, 1);
    assert.equal(cands[0]?.count, 3);
    assert.equal(cands[0]?.sessions, 3);
    assert.match(cands[0]?.example ?? "", /keep code quality high/i);
    assert.equal(cands[0]?.correction, false);
    db.close();
  });

  it("flags a repeated correction and ranks cross-session above a single-session nag", () => {
    const db = fresh();
    // correction, 3× across 3 sessions
    seed(db, "x1", "s1", "no stop doing that");
    seed(db, "x2", "s2", "No, stop doing that.");
    seed(db, "x3", "s3", "no stop doing that");
    // non-correction, 4× but all in ONE session (a nagging loop)
    seed(db, "y1", "s9", "please add the export line");
    seed(db, "y2", "s9", "please add the export line");
    seed(db, "y3", "s9", "please add the export line");
    seed(db, "y4", "s9", "please add the export line");
    const cands = learnRecurring(db);
    assert.equal(cands.length, 2);
    // cross-session (3) ranks above single-session (1) even though its raw count is lower
    assert.equal(cands[0]?.sessions, 3);
    assert.equal(cands[0]?.correction, true);
    assert.equal(cands[1]?.sessions, 1);
    assert.equal(cands[1]?.count, 4);
    db.close();
  });

  it("isBoilerplate flags harness scaffolding but not real instructions", () => {
    // scaffolding — filtered
    assert.equal(isBoilerplate("<system-reminder>do X</system-reminder>"), true);
    assert.equal(isBoilerplate("  <local-command-caveat> ... "), true);
    assert.equal(isBoilerplate("/model claude-sonnet"), true);
    assert.equal(isBoilerplate("/clear"), true);
    assert.equal(isBoilerplate("Continue from where you left off"), true);
    assert.equal(
      isBoilerplate("This session is being continued from a previous conversation. Summary:"),
      true,
    );
    assert.equal(isBoilerplate("   "), true);
    assert.equal(isBoilerplate("Stop hook feedback: [~/.claude/x.sh]: uncommitted changes"), true);
    assert.equal(isBoilerplate("UserPromptSubmit hook success: You have local memory…"), true);
    assert.equal(
      isBoilerplate("[Image: original 2560x2000. Multiply coordinates by 1.28 …]"),
      true,
    );
    // real instructions — kept
    assert.equal(isBoilerplate("always run the tests before pushing"), false);
    assert.equal(isBoilerplate("/etc/hosts is wrong, fix the resolver"), false); // path, not a command
    assert.equal(isBoilerplate("no, use the wrapper instead"), false);
  });

  it("excludes harness scaffolding from candidates even when it recurs 3×+", () => {
    const db = fresh();
    // scaffolding repeated across sessions — must NOT surface
    seed(db, "s1a", "s1", "<system-reminder>reindex the store</system-reminder>");
    seed(db, "s1b", "s2", "<system-reminder>reindex the store</system-reminder>");
    seed(db, "s1c", "s3", "<system-reminder>reindex the store</system-reminder>");
    seed(db, "m1", "s1", "/model claude-sonnet");
    seed(db, "m2", "s2", "/model claude-sonnet");
    seed(db, "m3", "s3", "/model claude-sonnet");
    seed(db, "k1", "s1", "Continue from where you left off");
    seed(db, "k2", "s2", "Continue from where you left off");
    seed(db, "k3", "s3", "Continue from where you left off");
    // a genuine recurring instruction alongside the noise — must be the only candidate
    seed(db, "r1", "s1", "prefer the self-healing wrapper for hooks");
    seed(db, "r2", "s2", "prefer the self-healing wrapper for hooks");
    seed(db, "r3", "s3", "prefer the self-healing wrapper for hooks");
    const cands = learnRecurring(db);
    assert.equal(cands.length, 1, "scaffolding filtered, only the real instruction remains");
    assert.match(cands[0]?.example ?? "", /self-healing wrapper/i);
    db.close();
  });

  it("respects minCount / minSessions thresholds", () => {
    const db = fresh();
    seed(db, "a1", "s1", "twice only instruction here");
    seed(db, "a2", "s2", "twice only instruction here");
    assert.equal(learnRecurring(db).length, 0); // default minCount=3 → below threshold
    assert.equal(learnRecurring(db, { minCount: 2 }).length, 1); // lowered → surfaces
    assert.equal(learnRecurring(db, { minCount: 2, minSessions: 3 }).length, 0); // needs 3 sessions
    db.close();
  });
});

// kit-research `rules-that-never-load-vs-kit`: 40 of 64 turns in a 12-session fixture were
// "carry on" / "continue" / "keep going", and `learn` listed none of them (< 3 words).
describe("memory learn — short continuations and corrections", () => {
  const fresh = () => openMemoryDb(":memory:");
  let n = 0;
  const turn = (db: DatabaseSync, sessionId: string, type: "user" | "assistant", content: string) =>
    insertMessage(db, { uuid: `t${n++}`, sessionId, type, role: type, content });
  const askThen = (db: DatabaseSync, sessionId: string, reply: string) => {
    turn(db, sessionId, "assistant", "Done with step 1. Should I proceed with the next step?");
    turn(db, sessionId, "user", reply);
  };

  it("groups carry on / continue / keep going across 12 sessions into one correction row", () => {
    const db = fresh();
    const replies = ["carry on", "Carry on.", "continue", "Continue.", "keep going"];
    for (let i = 0; i < 12; i++) askThen(db, `s${i}`, replies[i % replies.length] ?? "");
    const cands = learnRecurring(db);
    assert.equal(cands.length, 1, JSON.stringify(cands));
    assert.equal(cands[0]?.count, 12);
    assert.equal(cands[0]?.sessions, 12);
    assert.equal(cands[0]?.correction, true);
    assert.deepEqual(cands[0]?.variants, ["carry on", "continue", "keep going"]);
    db.close();
  });

  it("keeps a short reply to an assistant question even within one session", () => {
    const db = fresh();
    for (let i = 0; i < 3; i++) askThen(db, "s1", "continue");
    assert.equal(learnRecurring(db)[0]?.count, 3);
    db.close();
  });

  it("drops short chatter that neither spans 3 sessions nor answers a question", () => {
    const db = fresh();
    for (let i = 0; i < 4; i++) {
      turn(db, "s1", "assistant", "I ran the build. It passed.");
      turn(db, "s1", "user", "ok");
    }
    turn(db, "s2", "user", "ok");
    turn(db, "s3", "user", "continue with the refactor"); // a sentence, not a bare continuation
    assert.deepEqual(learnRecurring(db), []);
    db.close();
  });

  it("never keeps bare acknowledgements, even across 12 sessions, while carry on groups", () => {
    const db = fresh();
    for (let i = 0; i < 12; i++) {
      askThen(db, `s${i}`, i % 2 ? "OK." : "yes");
      askThen(db, `s${i}`, i % 2 ? "Thanks!" : "looks good");
      askThen(db, `s${i}`, i % 2 ? "carry on" : "Continue.");
    }
    const cands = learnRecurring(db);
    assert.equal(cands.length, 1, JSON.stringify(cands));
    assert.equal(cands[0]?.count, 12);
    assert.deepEqual(cands[0]?.variants, ["carry on", "continue"]);
    db.close();
  });

  it("askedToContinue reads a trailing question or a request for confirmation", () => {
    assert.equal(askedToContinue("Tests pass. Want me to commit?"), true);
    assert.equal(askedToContinue("Should I proceed with **step 2?**"), true);
    assert.equal(askedToContinue("Let me know if you want the rest."), true);
    assert.equal(askedToContinue("Why did it fail? The cache was stale. Fixed."), false);
  });
});

describe("memory learn — correction flag", () => {
  it("isCorrection flags forgot / again / still / remember to, not ordinary sentences", () => {
    const yes = [
      "you forgot to run the tests",
      "You forgot to run the tests again",
      "you ve forgotten the changelog",
      "it is still not working",
      "the build still isn't passing",
      "remember to update the docs",
      "the import is broken again",
      "you did it again",
    ];
    const no = [
      "check again tomorrow",
      "is the server still running",
      "I remember the old API",
      "run the tests again after the merge",
      "still waiting on the review",
      "please add the export line",
    ];
    for (const s of yes) assert.equal(isCorrection(normalizeInstruction(s)), true, s);
    for (const s of no) assert.equal(isCorrection(normalizeInstruction(s)), false, s);
  });
});
