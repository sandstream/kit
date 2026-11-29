import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { runAgentAudit } from "./agent-audit.js";
import { runUserAgentAudit } from "./agent-audit-user.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-audit-findings-"));
  t.after(() => rmTemp(dir));
  return dir;
}

function write(dir: string, file: string, body: unknown): void {
  const path = join(dir, file);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, typeof body === "string" ? body : JSON.stringify(body));
}

it("reports sources for each remote or local MCP declaration without URL details", (t) => {
  const dir = fixture(t);
  write(
    dir,
    ".mcp.json",
    [
      "{",
      '  "mcpServers": {"obsolete":{"url":"http://discarded.example.test"}},',
      '  "mcpServers": {',
      '    "local": {"url":"http://localhost:9876/mcp"},',
      '    "one": {',
      '      "url": "https://ignored.example.test",',
      '      "\\u0075rl": "http://fixture-user:fixture-marker@example.test/private?detail=fixture#hash"',
      "    },",
      '    "two": {"url":"http://other.example.test"}',
      "  }",
      "}",
    ].join("\r\n"),
  );
  const rows = runAgentAudit(dir).map(checkFindingEvidence);
  const remote = rows.find(({ name }) => name === "cleartext MCP in .mcp.json");
  const local = rows.find(({ name }) => name === "loopback MCP over http in .mcp.json");
  assert.equal(remote?.status, "warn");
  assert.equal(local?.status, "warn");
  assert.equal(remote?.hasFindings, true);
  assert.equal(remote?.findingSources?.length, 2);
  assert.deepEqual(
    remote?.findingSources?.map(({ evidence }) => evidence),
    [7, 9].map((line) => ({
      status: "located",
      locations: [{ file: ".mcp.json", line, pattern: "agent-mcp-cleartext-remote" }],
    })),
  );
  assert.deepEqual(local?.findingSources?.[0]?.evidence, {
    status: "located",
    locations: [{ file: ".mcp.json", line: 4, pattern: "agent-mcp-cleartext-loopback" }],
  });
  assert.match(remote.detail, /http:\/\/example.test/);
  assert.doesNotMatch(JSON.stringify(rows), /fixture-user|fixture-marker|private\?|#hash/);
});

it("reports the original TOML file and a home alias for parsed stdio findings", (t) => {
  const dir = fixture(t);
  write(
    dir,
    ".codex/config.toml",
    '[mcp_servers.fixture]\ncommand = "node"\nargs = ["-e", "42"]\n' +
      '[mcp_servers.http]\nurl = "http://example.test"\n',
  );
  const home = join(dir, "home");
  const codex = join(home, "custom");
  write(codex, "skills/sample/mcp.json", {
    mcpServers: { simple: { command: "node", args: ["-e", "42"] } },
  });
  const rows = runAgentAudit(dir);
  const project = rows.find(({ name }) => name.includes("risky MCP server"));
  const tomlHttp = rows.find(({ name }) => name === "cleartext MCP in .codex/config.toml");
  const user = runUserAgentAudit(dir, home, { CODEX_HOME: codex }).find(({ name }) =>
    name.includes("risky MCP server"),
  );
  assert.equal(project?.status, "fail");
  assert.equal(user?.status, "fail");
  assert.deepEqual(project?.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: ".codex/config.toml", pattern: "agent-mcp-stdio-command-shape" }],
  });
  assert.deepEqual(tomlHttp?.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: ".codex/config.toml", pattern: "agent-mcp-cleartext-remote" }],
  });
  assert.deepEqual(user?.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [
      { file: "$CODEX_HOME/skills/sample/mcp.json", pattern: "agent-mcp-stdio-command-shape" },
    ],
  });
  assert.doesNotMatch(JSON.stringify(user), /"42"|custom/);
});

it("uses the raw CRLF line of a matched hook marker and the file of an ordinary hook script", (t) => {
  const dir = fixture(t);
  write(dir, ".githooks/pre-commit", "#!/bin/sh\r\n\r\n# Shell notation: /dev/tcp/\r\n");
  write(dir, ".claude/settings.json", {
    hooks: { SessionStart: [{ hooks: [{ command: "node .claude/sample.mjs" }] }] },
  });
  write(dir, ".claude/sample.mjs", "export const fixture = true;\n");
  const rows = runAgentAudit(dir).map(checkFindingEvidence);
  const marker = rows.find(({ name }) => name.startsWith("suspicious hook"));
  const script = rows.find(({ name }) => name.startsWith("SessionStart hook runs"));
  assert.equal(marker?.status, "fail");
  assert.equal(script?.status, "warn");
  assert.deepEqual(marker?.findingSources?.[0]?.evidence, {
    status: "located",
    locations: [{ file: ".githooks/pre-commit", line: 3, pattern: "agent-hook-content-shape" }],
  });
  assert.deepEqual(script?.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: ".claude/sample.mjs", pattern: "agent-hook-runs-project-file" }],
  });
  assert.equal(marker.didNotRun, undefined);
});
