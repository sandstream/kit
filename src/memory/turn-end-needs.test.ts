import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  NEEDS_LINE,
  TURN_END_REASON,
  endsWithNeedsLine,
  lastAssistantText,
  readTranscriptTail,
  turnEndOutput,
} from "./turn-end-needs.js";
import { installTurnEndHooks, uninstallTurnEndHooks } from "./install.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const BLOCK = JSON.stringify({ decision: "block", reason: TURN_END_REASON });
const noTranscript = (): string | undefined => undefined;

describe("needs line grammar", () => {
  it("accepts each kind, alone or with text after an em dash or a hyphen", () => {
    for (const line of [
      "needs: none",
      "needs: answer — which branch to use",
      "needs: review - PR is ready",
      "needs: decision — keep or drop the flag",
    ]) {
      assert.ok(NEEDS_LINE.test(line), line);
    }
  });

  it("refuses other kinds, missing text after a dash, and other casing", () => {
    for (const line of [
      "needs: maybe",
      "needs: answer —",
      "Needs: none",
      "needs:none",
      "need: none",
    ]) {
      assert.ok(!NEEDS_LINE.test(line), line);
    }
  });

  it("reads only the last non-empty line, trimmed", () => {
    assert.ok(endsWithNeedsLine("Done.\n\nneeds: none  \n\n"));
    assert.ok(!endsWithNeedsLine("needs: none\nOne more thing."));
    assert.ok(!endsWithNeedsLine(""));
  });
});

describe("turn-end Stop hook decision", () => {
  it("allows a final message that ends with the line", () => {
    const out = turnEndOutput(
      { last_assistant_message: "All tests pass.\nneeds: review — PR #12" },
      noTranscript,
    );
    assert.equal(out, undefined);
  });

  it("blocks once with the reason when the line is missing", () => {
    const out = turnEndOutput({ last_assistant_message: "All tests pass." }, noTranscript);
    assert.equal(out, BLOCK);
  });

  it("allows when stop_hook_active is true, so it never loops", () => {
    const out = turnEndOutput(
      { stop_hook_active: true, last_assistant_message: "no line" },
      noTranscript,
    );
    assert.equal(out, undefined);
  });

  it("fails open on a missing or malformed payload", () => {
    assert.equal(turnEndOutput(undefined, noTranscript), undefined);
    assert.equal(turnEndOutput({ last_assistant_message: 42 }, noTranscript), undefined);
    assert.equal(turnEndOutput({ transcript_path: 7 }, noTranscript), undefined);
    assert.equal(
      turnEndOutput({ transcript_path: "/x" }, () => "not json\n{"),
      undefined,
      "a transcript with no assistant text allows",
    );
  });
});

describe("transcript fallback", () => {
  let tmp: string;
  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-turn-end-"));
  });
  after(() => rmTemp(tmp));

  const claudeRecord = (text: string, extra: Record<string, unknown> = {}) =>
    JSON.stringify({
      type: "assistant",
      ...extra,
      message: { role: "assistant", content: [{ type: "text", text }] },
    });

  it("reads the last Claude Code assistant text record from the file", () => {
    const path = join(tmp, "claude.jsonl");
    writeFileSync(
      path,
      [
        claudeRecord("earlier\nneeds: none"),
        JSON.stringify({ type: "user", message: { role: "user", content: "go on" } }),
        claudeRecord("final answer without the line"),
        claudeRecord("a subagent line", { isSidechain: true }),
        JSON.stringify({
          type: "assistant",
          message: { content: [{ type: "tool_use", name: "Bash", input: {} }] },
        }),
        "",
      ].join("\n"),
    );
    assert.equal(turnEndOutput({ transcript_path: path }), BLOCK);
    writeFileSync(path, claudeRecord("done\nneeds: answer - which port?") + "\n");
    assert.equal(turnEndOutput({ transcript_path: path }), undefined);
  });

  it("reads a Codex rollout assistant message", () => {
    const rollout = JSON.stringify({
      type: "response_item",
      payload: {
        type: "message",
        role: "assistant",
        content: [{ type: "output_text", text: "ok\nneeds: decision — ship it?" }],
      },
    });
    assert.equal(lastAssistantText(rollout), "ok\nneeds: decision — ship it?");
  });

  it("prefers last_assistant_message and falls back when it is empty", () => {
    const path = join(tmp, "fallback.jsonl");
    writeFileSync(path, claudeRecord("from the file") + "\n");
    assert.equal(
      turnEndOutput({ last_assistant_message: "needs: none", transcript_path: path }),
      undefined,
    );
    assert.equal(turnEndOutput({ last_assistant_message: "", transcript_path: path }), BLOCK);
  });

  it("reads only the tail and drops the partial first line", () => {
    const path = join(tmp, "tail.jsonl");
    writeFileSync(path, claudeRecord("x".repeat(500)) + "\n" + claudeRecord("needs: none") + "\n");
    const tail = readTranscriptTail(path, 200);
    assert.ok(tail !== undefined && !tail.includes("xxxx"));
    assert.equal(lastAssistantText(tail ?? ""), "needs: none");
  });

  it("allows when the transcript is missing or not a regular file", () => {
    assert.equal(readTranscriptTail(join(tmp, "absent.jsonl")), undefined);
    assert.equal(readTranscriptTail(tmp), undefined);
    assert.equal(turnEndOutput({ transcript_path: join(tmp, "absent.jsonl") }), undefined);
  });
});

describe("turn-end transcript reader and FIFOs", () => {
  let tmp: string;
  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-turn-end-fifo-"));
  });
  after(() => rmTemp(tmp));

  it(
    "does not block on a FIFO named as the transcript",
    { skip: process.platform === "win32" ? "Windows has no FIFOs (mkfifo)" : false },
    () => {
      const fifo = join(tmp, "transcript.fifo");
      const made = spawnSync("mkfifo", [fifo]);
      if (made.status !== 0) return;
      // Opened without O_NONBLOCK, this read would wait for a writer forever.
      assert.equal(readTranscriptTail(fifo), undefined);
    },
  );
});

describe("turn-end hook installer", () => {
  let tmp: string;
  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-turn-end-install-"));
  });
  after(() => rmTemp(tmp));

  const stopCommands = (path: string): string[] => {
    const s = JSON.parse(readFileSync(path, "utf8")) as {
      hooks?: { Stop?: Array<{ hooks: Array<{ command: string }> }> };
    };
    return (s.hooks?.Stop ?? []).flatMap((g) => g.hooks.map((h) => h.command));
  };

  it("writes the Stop hook to both harnesses, keeps other hooks, and is idempotent", () => {
    const claude = join(tmp, "claude", "settings.json");
    const codex = join(tmp, "codex", "hooks.json");
    const first = installTurnEndHooks(claude, codex);
    assert.deepEqual(first.claude.added, ["Stop"]);
    assert.deepEqual(first.codex.added, ["Stop"]);
    const second = installTurnEndHooks(claude, codex);
    assert.deepEqual(second.claude.added, []);
    assert.deepEqual(second.claude.alreadyPresent, ["Stop"]);
    const cmds = stopCommands(claude);
    assert.equal(cmds.length, 1);
    assert.ok(cmds[0].endsWith("memory hook turn-end"));
    assert.equal(stopCommands(codex).length, 1);
  });

  it("uninstall removes only kit's Stop hook", () => {
    const claude = join(tmp, "other", "settings.json");
    const codex = join(tmp, "other", "hooks.json");
    installTurnEndHooks(claude, codex);
    const s = JSON.parse(readFileSync(claude, "utf8")) as {
      hooks: { Stop: Array<{ hooks: Array<{ type: string; command: string }> }> };
    };
    s.hooks.Stop.push({ hooks: [{ type: "command", command: "other-tool" }] });
    writeFileSync(claude, JSON.stringify(s));
    const removed = uninstallTurnEndHooks(claude, codex);
    assert.deepEqual(removed.claude, ["Stop"]);
    assert.deepEqual(stopCommands(claude), ["other-tool"]);
  });

  it("the memory installer alone writes no Stop hook (the hook is opt-in)", async () => {
    const claude = join(tmp, "memory-only", "settings.json");
    const { installMemoryHooks } = await import("./install.js");
    const prevMarker = process.env.KIT_MEMORY_HOOK_MARKER;
    process.env.KIT_MEMORY_HOOK_MARKER = join(tmp, "marker");
    try {
      installMemoryHooks(claude);
    } finally {
      if (prevMarker === undefined) delete process.env.KIT_MEMORY_HOOK_MARKER;
      else process.env.KIT_MEMORY_HOOK_MARKER = prevMarker;
    }
    assert.ok(existsSync(claude));
    assert.deepEqual(stopCommands(claude), []);
  });
});
