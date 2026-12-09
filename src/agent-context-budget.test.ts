/**
 * What kit puts in front of an agent, pinned.
 *
 * Every byte kit injects competes for the model's attention in every session of every project that
 * installs it:
 *   - the managed CLAUDE.md / AGENTS.md block (`KIT_INSTRUCTION`), written into each project;
 *   - the MCP tool list (`tools/list`), paid once per session by any agent that connects;
 *   - the session-start line (`kit hooks context`), printed when declared git hooks do not run;
 *   - the memory hooks' own text: the SessionStart recovery (`recoverSessionStart`) and the reminder
 *     before every prompt (`userPromptSubmitReminder`), rendered from a fixed fixture so the count
 *     moves only when kit's wording or framing does.
 *
 * T3 Code pins its own agent context the same way (kit-research `t3code-seven-practices-vs-kit`):
 * a measured budget that only moves on purpose. Here the budget is `agent-context-budget.json`
 * and this test requires the measurement to EQUAL it. Growth fails, so it shows up in the diff of
 * that file and the pull request has to say why. A cut fails too, so the file never drifts above
 * reality and a later increase cannot hide in the slack.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { KIT_INSTRUCTION } from "./agent-config.js";
import { hooksContextNote } from "./hooks-context.js";
import { createMcpServer } from "./mcp-server.js";
import { insertMessage, openMemoryDb, upsertSession } from "./memory/db.js";
import { recoverSessionStart, userPromptSubmitReminder } from "./memory/hook.js";
import { palAdd } from "./memory/pal.js";
import { shareEntry } from "./memory/shared.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const BUDGET_FILE = join(resolve(import.meta.dirname, ".."), "src", "agent-context-budget.json");

interface Budget {
  claude_md_block_chars: number;
  mcp_tools_list_chars: number;
  mcp_tool_count: number;
  session_start_line_max_chars: number;
  memory_session_start_chars: number;
  memory_user_prompt_chars: number;
}

async function mcpToolList(): Promise<{ chars: number; count: number }> {
  const server = createMcpServer();
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "context-budget", version: "1.0.0" }, { capabilities: {} });
  await server.connect(serverSide);
  await client.connect(clientSide);
  try {
    const { tools } = await client.listTools();
    return { chars: JSON.stringify(tools).length, count: tools.length };
  } finally {
    await client.close();
  }
}

/** The longest line `kit hooks context` can print: every standard hook, each broken. */
function longestSessionStartLine(): number {
  const hooks = ["pre-commit", "commit-msg", "pre-push", "post-checkout", "post-merge"];
  const note = hooksContextNote(
    hooks.map((hookName) => ({
      hookName,
      installed: true,
      executable: false,
      upToDate: false,
      detail: "",
    })),
  );
  return note?.length ?? 0;
}

/**
 * The memory hooks' injected text, rendered from a fixed fixture in a throwaway store and project:
 * six recent messages (the recovery default), three active shared decisions (the recovery cap) and
 * one open action item. Every environment input the hooks read is pinned: no update notice
 * (KIT_NO_UPDATE_CHECK), a fixed device id (no degraded-identity warning), an empty worker log
 * and a project that is not a git repository (no touched-area or aging notice). The temporary
 * project path differs per OS, so it is replaced by a fixed placeholder before counting.
 * Decisions are dated now, so their age label is always "today".
 */
function memoryHookTexts(): { sessionStart: string; userPrompt: string } {
  const keys = ["KIT_MEMORY_DIR", "KIT_MEMORY_DB", "KIT_NO_UPDATE_CHECK", "KIT_DEVICE_ID"] as const;
  const saved = keys.map((key) => [key, process.env[key]] as const);
  const prevCwd = process.cwd();
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "kit-ctx-budget-")));
  const root = join(tmp, "project");
  const store = join(tmp, "store");
  try {
    process.env.KIT_MEMORY_DIR = store;
    process.env.KIT_MEMORY_DB = join(store, "memory.db");
    process.env.KIT_NO_UPDATE_CHECK = "1";
    process.env.KIT_DEVICE_ID = "context-budget-device";
    mkdirSync(root, { recursive: true });
    process.chdir(root);

    const db = openMemoryDb();
    try {
      upsertSession(db, { sessionId: "budget", harness: "claude-code" });
      for (let i = 1; i <= 6; i++) {
        insertMessage(db, {
          uuid: `budget-${i}`,
          sessionId: "budget",
          type: i % 2 ? "user" : "assistant",
          role: i % 2 ? "user" : "assistant",
          content: `recorded turn number ${i} about the release`,
          cwd: root,
          gitBranch: "main",
          timestamp: `2026-01-0${i}T10:00:00Z`,
        });
      }
      palAdd(db, { title: "approve the release notes", scope: root });
    } finally {
      db.close();
    }
    const now = new Date().toISOString();
    for (const [area, kind, title] of [
      ["release", "decision", "tag only from main"],
      ["ci", "convention", "pin actions by sha"],
      ["auth", "security", "rotate the deploy key yearly"],
    ] as const) {
      shareEntry(root, { area, kind, title, body: "" }, now);
    }

    const placeholder = (text: string) => text.split(root).join("<project>");
    return {
      sessionStart: placeholder(recoverSessionStart({ root }).context),
      userPrompt: placeholder(userPromptSubmitReminder()),
    };
  } finally {
    process.chdir(prevCwd);
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmTemp(tmp);
  }
}

describe("agent context budget", () => {
  it("what kit injects into an agent equals the pinned budget; change the budget on purpose", async () => {
    const budget = JSON.parse(readFileSync(BUDGET_FILE, "utf8")) as Budget;
    const mcp = await mcpToolList();
    const memory = memoryHookTexts();
    const measured: Budget = {
      claude_md_block_chars: KIT_INSTRUCTION.length,
      mcp_tools_list_chars: mcp.chars,
      mcp_tool_count: mcp.count,
      session_start_line_max_chars: longestSessionStartLine(),
      memory_session_start_chars: memory.sessionStart.length,
      memory_user_prompt_chars: memory.userPrompt.length,
    };
    assert.deepEqual(
      measured,
      budget,
      "kit's injected agent context changed. If it grew, cut it or update " +
        "src/agent-context-budget.json and say why in the pull request; if it shrank, lower the budget.",
    );
  });
});
