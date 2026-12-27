import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkClaudeMcpTrust } from "./check-hooks-disabled.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("project MCP servers trusted unseen", () => {
  it("warns for a true, and follows the file that wins", (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-mcp-trust-"));
    t.after(() => rmTemp(root));
    mkdirSync(join(root, ".claude"));
    const row = () =>
      checkClaudeMcpTrust(root, { home: join(root, "home"), env: {}, managedDirs: [] });
    const write = (name: string, on: boolean) =>
      writeFileSync(
        join(root, ".claude", name),
        JSON.stringify({ enableAllProjectMcpServers: on }),
      );
    assert.equal(row().status, "pass");
    write("settings.json", true);
    assert.equal(row().status, "warn");
    assert.equal(row().severity, "low");
    assert.match(row().detail, /true in \.claude\/settings\.json/);
    write("settings.local.json", false);
    assert.equal(row().status, "pass");
  });
});
