import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { runAgentTrifecta } from "./agent-trifecta.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { SecurityCheckResult } from "./check-security.js";

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "kit-grant-evidence-"));
  t.after(() => rmTemp(dir));
  return { root: join(dir, "repo"), home: join(dir, "home") };
}

function write(root: string, file: string, value: unknown): void {
  const path = join(root, file);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value));
}

const reported = (file: string, pattern: string) => ({
  status: "missing",
  reported: [{ file, pattern }],
});
const located = (file: string, line: number, pattern: string) => ({
  status: "located",
  locations: [{ file, line, pattern }],
});
function sources(row: SecurityCheckResult | undefined) {
  assert.ok(row);
  assert.equal(row.status, "warn");
  assert.equal(row.hasFindings, true);
  assert.equal(row.scanIncomplete, undefined);
  return row.findingSources?.map(({ evidence }) => evidence);
}

it("retains only surviving settings grants and separates inherited and explicit tool providers", (t) => {
  const { root, home } = setup(t);
  write(home, ".claude/settings.json", {
    permissions: { allow: ["WebFetch", "FutureFixtureCapability"] },
  });
  write(root, ".claude/settings.json", { permissions: { allow: ["Edit", "Read"] } });
  write(root, ".claude/settings.local.json", {
    permissions: { allow: ["BlockedFixtureCapability"], deny: ["BlockedFixtureCapability"] },
  });
  write(root, ".claude/agents/inherited.md", "---\nname: inherited\n---\n");
  write(
    root,
    ".claude/agents/explicit.md",
    "---\r\nname: explicit\r\ntools: WebFetch, Read\r\n---\r\n",
  );
  const rows = runAgentTrifecta(root, home).map(checkFindingEvidence);
  const row = (name: string) => rows.find((r) => r.name === name);
  assert.deepEqual(sources(row("write access without confirmation: main session")), [
    reported(".claude/settings.json", "agent-write-without-confirmation"),
  ]);
  for (const unit of ["main session", "agent inherited"]) {
    assert.deepEqual(sources(row(`lethal trifecta: ${unit}`)), [
      reported("~/.claude/settings.json", "agent-tool-trifecta"),
      reported(".claude/settings.json", "agent-tool-trifecta"),
    ]);
  }
  assert.deepEqual(sources(row("lethal trifecta: agent explicit")), [
    located(".claude/agents/explicit.md", 3, "agent-tool-trifecta"),
  ]);
  const unknown = row("lethal trifecta: unclassified grants");
  assert.deepEqual(sources(unknown), [
    reported("~/.claude/settings.json", "agent-unclassified-grant"),
  ]);
  assert.doesNotMatch(
    JSON.stringify(unknown?.findingSources),
    /FutureFixtureCapability|BlockedFixtureCapability/,
  );
});

it("binds implicit grants to the effective CRLF defaultMode and excludes overridden or unparsed modes", (t) => {
  const { root, home } = setup(t);
  write(home, ".claude/settings.json", { permissions: { defaultMode: "bypassPermissions" } });
  write(root, ".claude/settings.json", "{");
  write(
    root,
    ".claude/settings.local.json",
    [
      "{",
      '  "permissions": {',
      '    "defaultMode": "plan",',
      '    "\\u0064efaultMode": "acceptEdits"',
      "  }",
      "}",
    ].join("\r\n"),
  );
  const rows = runAgentTrifecta(root, home).map(checkFindingEvidence);
  assert.deepEqual(
    sources(rows.find(({ name }) => name === "write access without confirmation: main session")),
    [located(".claude/settings.local.json", 4, "agent-write-without-confirmation")],
  );
  assert.ok(rows.every(({ name }) => name !== "lethal trifecta: main session"));
});

it("keeps both providers for an explicit subagent write and omits a nonwriter", (t) => {
  const { root, home } = setup(t);
  write(root, ".claude/settings.local.json", { permissions: { allow: ["Edit"] } });
  write(home, ".claude/agents/writer.md", "---\nname: writer\ntools:\n  - Write\n---\n");
  write(root, ".claude/agents/reader.md", "---\nname: reader\ntools: Read\n---\n");
  const rows = runAgentTrifecta(root, home).map(checkFindingEvidence);
  assert.deepEqual(
    sources(rows.find(({ name }) => name === "write access without confirmation: agent writer")),
    [
      reported(".claude/settings.local.json", "agent-write-without-confirmation"),
      located("~/.claude/agents/writer.md", 4, "agent-write-without-confirmation"),
    ],
  );
  assert.ok(rows.every(({ name }) => name !== "write access without confirmation: agent reader"));
});

it("anchors wildcard permissions to their effective provider", (t) => {
  const { root, home } = setup(t);
  write(home, ".claude/settings.json", {
    permissions: { allow: ["Edit", "DiscardedFixtureCapability"] },
  });
  write(
    root,
    ".claude/settings.json",
    '{\n  "permissions": {\n    "defaultMode": "bypassPermissions"\n  }\n}',
  );
  write(root, ".claude/settings.local.json", { permissions: { ask: ["Bash", "PowerShell"] } });
  write(root, ".claude/agents/explicit.md", "---\nname: explicit\ntools: *\n---\n");
  const rows = runAgentTrifecta(root, home).map(checkFindingEvidence);
  const row = (name: string) => rows.find((r) => r.name === name);
  assert.deepEqual(sources(row("lethal trifecta: main session")), [
    located(".claude/settings.json", 3, "agent-tool-trifecta"),
  ]);
  const subagentWrite = row("write access without confirmation: agent explicit");
  assert.deepEqual(sources(subagentWrite), [
    located(".claude/settings.json", 3, "agent-write-without-confirmation"),
    located(".claude/agents/explicit.md", 3, "agent-write-without-confirmation"),
  ]);
  assert.match(subagentWrite?.detail ?? "", /: Edit$/);
  assert.equal(row("lethal trifecta: unclassified grants"), undefined);
});
