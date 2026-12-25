import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { credentialNames, readAccess } from "./access-report.js";
import { renderAccess } from "./commands/access.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("kit access", () => {
  let dir = "";
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  };
  const read = () => readAccess(join(dir, "repo"), { home: join(dir, "home") });
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-access-"));
    write("repo/README.md", "x\n");
    write("home/.keep", "");
  });
  afterEach(() => rmTemp(dir));

  it("joins agents, MCP servers and workflow jobs, and prints no value", async () => {
    const value = "not-a-real-value-123";
    const server = { command: "x", env: { DB_PASSWORD: value, LOG_LEVEL: "1" }, trust: true };
    write(
      "repo/.mcp.json",
      JSON.stringify({ mcpServers: { db: server, plain: { command: "y" } } }),
    );
    write("repo/.codex/config.toml", 'approval_policy = "never"\n');
    write(
      "repo/.github/workflows/ci.yml",
      [
        "on: push",
        "permissions:\n  contents: read",
        "jobs:",
        "  test:\n    runs-on: x\n    steps:\n      - run: npm test",
        "  ship:\n    runs-on: x\n    permissions:\n      contents: write\n    steps:",
        "      - run: deploy\n        env:\n          T: ${{ secrets.DEPLOY_TOKEN }} ${{ secrets.GITHUB_TOKEN }}",
      ].join("\n") + "\n",
    );
    const report = await read();
    const seen = report.entries.map((e) => `${e.kind} | ${e.who} | ${e.has}`);
    assert.deepEqual(seen, [
      "agent | Codex .codex/config.toml | approvals off",
      'mcp-server | db | a credential: DB_PASSWORD; confirmations off: "trust": true',
      "workflow | ci.yml / ship | secrets DEPLOY_TOKEN; token can write: contents",
    ]);
    const text = renderAccess(report);
    assert.ok(!text.includes(value) && !JSON.stringify(report).includes(value));
    assert.match(
      text,
      /Not read[\s\S]*admins of the repository \(add --github\)[\s\S]*cloud accounts/,
    );
  });
  it("says that nothing was found in what was read, and names a config it could not read", async () => {
    assert.match(renderAccess(await read()), /Nothing found in what was read/);
    write("repo/.mcp.json", "{");
    assert.ok((await read()).notRead.includes(".mcp.json (unreadable)"));
  });
  it("finds a credential by name in variables, headers, docker -e and flags", () => {
    const entry = {
      headers: { Authorization: "Bearer x" },
      args: ["run", "-e", "KSM_CONFIG_BASE64=abc", "--api-key=abc", "--port=1", "https://x/token"],
    };
    assert.deepEqual(credentialNames(entry), ["Authorization", "KSM_CONFIG_BASE64", "--api-key"]);
  });
});
