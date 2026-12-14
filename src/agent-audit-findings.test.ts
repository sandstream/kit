import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { runAgentAudit } from "./agent-audit.js";
import { runUserAgentAudit } from "./agent-audit-user.js";
import { pluginRows } from "./agent-user-plugins.js";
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
      '  "mcpServers": {"obsolete":{"url":"http://discarded.example.invalid"}},',
      '  "mcpServers": {',
      '    "local → alias": {"url":"http://localhost:9876/mcp"},',
      '    "one": {',
      '      "url": "https://ignored.example.invalid",',
      '      "\\u0075rl": "http://fixture-user:fixture-marker@example.invalid/private?detail=fixture#hash"',
      "    },",
      '    "two": {"url":"http://other.example.invalid"}',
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
  assert.match(remote.detail, /http:\/\/example\.invalid/);
  assert.doesNotMatch(JSON.stringify(rows), /fixture-user|fixture-marker|private\?|#hash/);
});

it("reports the original TOML file and a home alias for parsed stdio findings", (t) => {
  const dir = fixture(t);
  write(
    dir,
    ".codex/config.toml",
    '[mcp_servers.fixture]\ncommand = "node"\nargs = ["-e", "42"]\n' +
      '[mcp_servers.http]\nurl = "http://example.invalid"\n',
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

it("keeps all declarations in a group when the display names only three", (t) => {
  const dir = fixture(t);
  write(dir, ".mcp.json", {
    servers: Object.fromEntries(
      ["one", "two", "three", "four"].map((name) => [name, { url: "http://" + name + ".invalid" }]),
    ),
  });
  const remote = runAgentAudit(dir).find((row) => row.name === "cleartext MCP in .mcp.json");
  assert.ok(remote);
  const row = checkFindingEvidence(remote);
  assert.equal(row.hasFindings, true);
  assert.equal(row.findingSources?.length, 4);
  assert.doesNotMatch(row.detail, /four\.invalid/);
});

it("keeps plugin loopback findings out of the remote group and hides raw URL parts in inventory", (t) => {
  const dir = fixture(t);
  write(dir, ".mcp.json", {
    mcpServers: {
      "local → alias": { url: "http://localhost:9876/fixture-local-private" },
      remote: { url: "http://fixture-name:fixture-value@remote.invalid/fixture-remote-private" },
      vendor: { url: "https://vendor.invalid/fixture-inventory-private" },
    },
  });
  const rows = pluginRows({ harness: "Claude Code", id: "fixture@test", dir });
  const remote = rows.find((row) => row.name.startsWith("cleartext MCP in "));
  assert.match(remote?.detail ?? "", /^1 MCP server\(s\).*http:\/\/remote\.invalid/);
  assert.doesNotMatch(remote?.detail ?? "", /localhost/);
  assert.match(rows.at(-1)?.detail ?? "", /https:\/\/vendor\.invalid/);
  assert.doesNotMatch(JSON.stringify(rows), /fixture-(?:name|value|[\w]+-private)/);
});

it("reports physical lines from read hook and agent files and a file label for clean scripts", (t) => {
  const dir = fixture(t);
  const marker = "# Fixture only\r\n\r\n# /dev/tcp/\r\n";
  write(dir, ".githooks/pre-commit", marker);
  write(dir, ".claude/skills/sample.mjs", marker);
  write(dir, ".claude/local.mjs", marker);
  write(dir, ".claude/clean.mjs", "export const fixture = true;\n");
  write(dir, ".claude/settings.json", {
    hooks: {
      SessionStart: [{ hooks: [{ command: "node .claude/local.mjs" }] }],
      Stop: [{ hooks: [{ command: "node .claude/clean.mjs" }] }],
    },
  });
  const rows = runAgentAudit(dir).map(checkFindingEvidence);
  for (const [prefix, file, status] of [
    ["suspicious hook", ".githooks/pre-commit", "fail"],
    ["malware-shaped skill", ".claude/skills/sample.mjs", "warn"],
    ["malware-shaped hook script", ".claude/local.mjs", "fail"],
  ]) {
    const row = rows.find((row) => row.name.startsWith(prefix));
    assert.equal(row?.status, status, prefix);
    assert.deepEqual(row?.findingSources?.[0]?.evidence, {
      status: "located",
      locations: [{ file, line: 3, pattern: "agent-hook-content-shape" }],
    });
  }
  const clean = rows.find((row) => row.name.startsWith("Stop hook runs"));
  assert.equal(clean?.status, "warn");
  assert.deepEqual(clean?.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: ".claude/clean.mjs", pattern: "agent-hook-runs-project-file" }],
  });
});

it("uses the settings file and rule for inline project and user hook commands", (t) => {
  const dir = fixture(t);
  const home = join(dir, "home");
  const body = { hooks: { SessionStart: [{ hooks: [{ command: "# /dev/tcp/" }] }] } };
  write(dir, ".claude/settings.json", body);
  write(home, ".codex/hooks.json", body);
  for (const [rowSet, file] of [
    [runAgentAudit(dir), ".claude/settings.json"],
    [runUserAgentAudit(dir, home, {}), "~/.codex/hooks.json"],
  ] as const) {
    const row = rowSet.find((row) => row.name.startsWith("malware-shaped command"));
    assert.equal(row?.status, "fail");
    assert.deepEqual(row?.findingSources?.[0]?.evidence, {
      status: "missing",
      reported: [{ file, pattern: "agent-hook-command-shape" }],
    });
  }
});

it("reports unverified coverage for configured script paths outside the project", (t) => {
  const dir = fixture(t);
  const root = join(dir, "project");
  const outside = join(dir, "private-fixture-dir");
  write(outside, "fixture.mjs", "// /dev/tcp/\n");
  mkdirSync(root);
  symlinkSync(outside, join(root, "linked"), process.platform === "win32" ? "junction" : "dir");
  write(root, ".claude/settings.json", {
    hooks: {
      SessionStart: [
        { hooks: [{ command: "node ../private-fixture-dir/fixture.mjs" }] },
        { hooks: [{ command: "node linked/fixture.mjs" }] },
      ],
    },
  });
  const rows = runAgentAudit(root).map(checkFindingEvidence);
  assert.equal(
    rows.some((row) => row.name.startsWith("malware-shaped hook script")),
    false,
  );
  const external = rows.find((row) => row.name.startsWith("hook file outside project"));
  assert.equal(external?.status, "fail");
  assert.equal(external?.scanIncomplete, true);
  assert.equal(external?.didNotRun, true);
  assert.equal(external?.findingSources, undefined);
  assert.doesNotMatch(JSON.stringify(external), /private-fixture|linked\/fixture|\/dev\/tcp/);
});
