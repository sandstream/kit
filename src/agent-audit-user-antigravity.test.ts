/**
 * Antigravity's user-level files (antigravity.google/docs/mcp, /skills, /settings, /permissions,
 * read 2026-12-11): the MCP config is read by the user audit; the hooks file and the CLI permission
 * rules are named as present and not read. Shape-only fixtures in a temp home.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runUserAgentAudit } from "./agent-audit-user.js";
import { jsonServerBlocks } from "./agent-audit-user-mcp.js";
import { unreadSurfaceRows } from "./agent-unread-surfaces.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { HARNESS_PATHS, shownPath } from "./utils/harness-paths.js";

function scratch(t: { after(fn: () => void): void }) {
  const root = mkdtempSync(join(tmpdir(), "kit-agy-root-"));
  const home = mkdtempSync(join(tmpdir(), "kit-agy-home-"));
  t.after(() => {
    rmTemp(root);
    rmTemp(home);
  });
  return { root, home };
}

function put(home: string, rel: string, text: string) {
  const abs = join(home, ...rel.split("/"));
  mkdirSync(join(abs, ".."), { recursive: true });
  writeFileSync(abs, text);
}

describe("Antigravity user-level rows", () => {
  it("are in the harness table with Antigravity's docs as source", () => {
    const rows = HARNESS_PATHS.filter((h) => h.harness === "Antigravity" && h.base === "home");
    assert.deepEqual(rows.map((h) => shownPath(h)).sort(), [
      "~/.gemini/antigravity-cli/settings.json",
      "~/.gemini/antigravity/skills",
      "~/.gemini/config/hooks.json",
      "~/.gemini/config/mcp_config.json",
      "~/.gemini/config/skills",
    ]);
    for (const h of rows) assert.match(h.source, /^antigravity\.google\/docs\//);
  });

  it("reads mcpServers from ~/.gemini/config/mcp_config.json", (t) => {
    const { root, home } = scratch(t);
    put(
      home,
      ".gemini/config/mcp_config.json",
      JSON.stringify({
        mcpServers: { lookup: { command: "npx", args: ["-y", "lookup-fixture"] } },
      }),
    );
    const rows = runUserAgentAudit(root, home, {});
    const hit = rows.filter((r) => r.name.includes("~/.gemini/config/mcp_config.json mcpServers"));
    assert.ok(hit.length > 0, JSON.stringify(rows.map((r) => r.name)));
    assert.ok(hit.some((r) => r.status === "warn" || r.status === "fail"));
  });

  it("names an unparseable mcp_config.json instead of passing it", (t) => {
    const { root, home } = scratch(t);
    put(home, ".gemini/config/mcp_config.json", "{ not json");
    const rows = runUserAgentAudit(root, home, {});
    assert.ok(
      rows.some((r) => r.name === "user MCP config not read: ~/.gemini/config/mcp_config.json"),
    );
  });

  it("names the hooks file and the CLI permission rules as not read", (t) => {
    const { root, home } = scratch(t);
    put(home, ".gemini/config/hooks.json", "{}");
    put(home, ".gemini/antigravity-cli/settings.json", '{"permissions":{"allow":[]}}');
    const detail = unreadSurfaceRows(root, home, {})
      .map((r) => r.detail)
      .join(" ");
    assert.match(detail, /~\/\.gemini\/config\/hooks\.json \(Antigravity global hooks\)/);
    assert.match(
      detail,
      /~\/\.gemini\/antigravity-cli\/settings\.json \(Antigravity CLI permission rules\)/,
    );
  });

  it("parses the servers block and gives null on a JSON error", () => {
    assert.deepEqual(jsonServerBlocks('{"mcpServers":{"a":{}}}', "~/x", "/r"), [
      { shown: "~/x mcpServers", servers: { a: {} }, root: "/r" },
    ]);
    assert.deepEqual(jsonServerBlocks("{}", "~/x", "/r"), []);
    assert.equal(jsonServerBlocks("{", "~/x", "/r"), null);
  });
});
