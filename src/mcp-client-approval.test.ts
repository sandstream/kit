import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  approveMcpClient,
  checkMcpClientApproval,
  listMcpClients,
  revokeMcpClient,
} from "./mcp-client-approval.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("mcp-client-approval registry", () => {
  let dir: string;
  let storePath: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-mcp-clients-"));
    storePath = join(dir, "mcp-clients.json");
  });
  afterEach(() => rmTemp(dir));

  it("denies unknown or invalid client IDs fail-closed", async () => {
    const unknown = await checkMcpClientApproval("chatgpt-web-1", "kit_check", { storePath });
    assert.equal(unknown.allowed, false);
    assert.match(unknown.reason, /not approved/);

    const bad = await checkMcpClientApproval("bad id with spaces", undefined, { storePath });
    assert.equal(bad.allowed, false);
  });

  it("approves a client with tool scoping, lists it, and enforces revocation", async () => {
    await approveMcpClient("claude-web:team-a", {
      storePath,
      nowIso: "2026-12-14T10:00:00.000Z",
      allowedTools: ["kit_check", "kit_review"],
    });
    const ok = await checkMcpClientApproval("claude-web:team-a", "kit_check", { storePath });
    assert.equal(ok.allowed, true);

    const wrongTool = await checkMcpClientApproval("claude-web:team-a", "kit_secrets", {
      storePath,
    });
    assert.equal(wrongTool.allowed, false);
    assert.match(wrongTool.reason, /not approved for tool/);

    const listed = await listMcpClients({ storePath });
    assert.equal(listed.length, 1);
    assert.deepEqual(listed[0].allowedTools, ["kit_check", "kit_review"]);

    await revokeMcpClient("claude-web:team-a", { storePath, nowIso: "2026-12-14T11:00:00.000Z" });
    const afterRevoke = await checkMcpClientApproval("claude-web:team-a", "kit_check", {
      storePath,
    });
    assert.equal(afterRevoke.allowed, false);
    assert.match(afterRevoke.reason, /revoked/);
  });
});
