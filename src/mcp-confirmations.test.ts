import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { claudeDesktopConfig, runClaudeDesktopAudit } from "./agent-audit-claude-desktop.js";
import { confirmationsOff, mcpConfirmationRows } from "./mcp-confirmations.js";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";

const IMAGE = "keeper/keeper-mcp-server:latest";
const docker = (...args: string[]) => ({ command: "docker", args: ["run", ...args, IMAGE] });
const OFF: [Record<string, unknown>, RegExp][] = [
  [docker("-e", "KSM_MCP_BATCH_MODE=true"), /BATCH_MODE/],
  [{ ...docker(), env: { KSM_MCP_BATCH_MODE: "1" } }, /BATCH_MODE/],
  [{ command: "/usr/local/bin/ksm-mcp", args: ["serve", "--auto-approve"] }, /--auto-approve/],
  [{ httpUrl: "https://x.example", trust: true }, /trust/],
  [{ command: "x", autoApprove: ["*"] }, /every tool/],
  [{ command: "x", alwaysAllow: ["read", "list"] }, /2 tool/],
];
const ON = [
  docker("-e", "KSM_MCP_BATCH_MODE=false"),
  docker(),
  { command: "other", args: ["--batch"] },
  { command: "x", trust: false, autoApprove: [] },
];

describe("agent-audit: MCP confirmations off", () => {
  for (const [entry, setting] of OFF) {
    it(`names ${setting.source}`, () => assert.match(confirmationsOff(entry) ?? "", setting));
  }
  it("is quiet where a person is still asked", () => {
    for (const entry of ON) assert.equal(confirmationsOff(entry), null, JSON.stringify(entry));
    assert.deepEqual(mcpConfirmationRows("not json", "x"), []);
  });
  it("is a warning in Claude Desktop's config, where Keeper's guide puts it", (t) => {
    const home = mkdtempSync(join(tmpdir(), "kit-mcp-confirm-"));
    t.after(() => rmTemp(home));
    const { path } = claudeDesktopConfig(home, {}, "linux");
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify({ mcpServers: { ksm: OFF[0]![0] } }));
    const row = runClaudeDesktopAudit(home, {}, "linux").find((r) => /confirm/.test(r.name));
    assert.equal(row?.status, "warn");
    assert.match(row!.name, /MCP server "ksm" in ~\/\.config\/Claude/);
  });
});
