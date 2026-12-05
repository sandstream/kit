import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { claudeServerBlocks, codexServerBlocks, serverBlockRows } from "./agent-audit-user-mcp.js";

describe("user MCP server blocks", () => {
  it("reads user scope and each project's local scope, with the home shown as ~", () => {
    const text = JSON.stringify({
      mcpServers: { a: { command: "a" } },
      projects: { "/h/app": { mcpServers: { b: { command: "b" } } }, "/h/x": {} },
    });
    const blocks = claudeServerBlocks(text, "~/.claude.json", "/h", "/r")!;
    assert.deepEqual(
      blocks.map((b) => [b.shown, b.root]),
      [
        ["~/.claude.json mcpServers", "/r"],
        ['~/.claude.json projects["~/app"].mcpServers', "/h/app"],
      ],
    );
    assert.equal(claudeServerBlocks(text, "~/.claude.json", "/h", "/r", false)!.length, 1);
    assert.equal(claudeServerBlocks("{", "~/.claude.json", "/h", "/r"), null);
  });

  it("reads Codex's [mcp_servers] and gives null on a TOML error", () => {
    const blocks = codexServerBlocks(
      '[mcp_servers.a]\ncommand = "a"\n',
      "~/.codex/config.toml",
      "/r",
    )!;
    assert.equal(blocks[0]!.shown, "~/.codex/config.toml [mcp_servers]");
    assert.equal(codexServerBlocks("[[", "x", "/r"), null);
  });

  it("gives one pass row for servers with no finding", () => {
    const rows = serverBlockRows({ shown: "x", servers: { a: { command: "a" } }, root: "/r" });
    assert.deepEqual(
      rows.map((r) => [r.status, r.name]),
      [["pass", "user MCP servers in x"]],
    );
  });
});
