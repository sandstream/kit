/** A record, never a stop, when an agent opens another session's transcript (B344). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { transcriptStoresRead } from "./gate-transcript-reads.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");
const read = (text: string, own = "me") => transcriptStoresRead([text], own);

describe("paths that hold another session's transcript", () => {
  it("names the harness, in either separator and through the config variables", () => {
    assert.deepEqual(read("cat ~/.claude/projects/p/other.jsonl"), ["claude-code"]);
    assert.deepEqual(read("type C:\\Users\\a\\.claude\\projects\\p\\x.jsonl"), ["claude-code"]);
    assert.deepEqual(read('grep -r key "$CLAUDE_CONFIG_DIR/projects"'), ["claude-code"]);
    assert.deepEqual(read("ls ~/.codex/sessions/2026"), ["codex"]);
    assert.deepEqual(read("jq . $CODEX_HOME/archived_sessions/a.jsonl"), ["codex"]);
    assert.deepEqual(read("cat ~/.gemini/tmp/ab12/chats/s.json"), ["gemini-cli"]);
  });

  it("leaves out this session's own, project memory, and other paths", () => {
    assert.deepEqual(read("tail ~/.claude/projects/p/me.jsonl"), []);
    assert.deepEqual(read("cat ~/.claude/projects/p/memory/MEMORY.md"), []);
    assert.deepEqual(read("cat ~/.claude/settings.json src/projects/a.ts sessions/b.ts"), []);
    assert.deepEqual(read("cat ~/.claude/projects/p/me.jsonl ~/.claude/projects/p/b.jsonl"), [
      "claude-code",
    ]);
  });
});

describe("gate-bash and another session's transcript", () => {
  const run = (t: { after(fn: () => void): void }, call: object) => {
    const home = mkdtempSync(join(tmpdir(), "kit-transcript-"));
    t.after(() => rmTemp(home));
    const r = spawnSync(process.execPath, [CLI, "gate-bash"], {
      cwd: home,
      input: JSON.stringify({ session_id: "me", ...call }),
      encoding: "utf8",
      env: { ...process.env, HOME: home, USERPROFILE: home, KIT_NON_INTERACTIVE: "1" },
    });
    const log = join(home, ".kit-audit.jsonl");
    return { r, log: existsSync(log) ? readFileSync(log, "utf8") : "" };
  };
  const bash = (command: string) => ({ tool_name: "Bash", tool_input: { command } });

  it("allows the command and records the harness, never the path", (t) => {
    const { r, log } = run(t, bash("cat ~/.claude/projects/client-x/other.jsonl"));
    assert.equal(r.status, 0, r.stderr);
    const event = JSON.parse(log.trim().split("\n").at(-1)!) as {
      operation: string;
      metadata: { stores: string };
    };
    assert.equal(event.operation, "transcript-read");
    assert.equal(event.metadata.stores, "claude-code");
    assert.doesNotMatch(log, /client-x|other\.jsonl/);
  });

  it("records a read tool, and writes nothing for an ordinary command", (t) => {
    const file_path = "/home/a/.codex/sessions/2026/r.jsonl";
    const tool = run(t, { tool_name: "read_file", tool_input: { file_path } });
    assert.equal(tool.r.status, 0, tool.r.stderr);
    assert.match(tool.log, /"stores":"codex"/);
    assert.equal(run(t, bash("ls -la")).log, "");
  });
});
