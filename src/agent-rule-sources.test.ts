/**
 * Where each harness keeps its saved rules, per OS: the managed and system paths come from each
 * vendor's documentation (kit-research `prismor-always-allowed-rules-vs-kit`). kit runs on Linux,
 * macOS and Windows, so each path is checked for all three, not only the one CI runs on.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it, type TestContext } from "node:test";

import { claudeManagedDir, collectRules, geminiSystemFiles } from "./agent-rule-sources.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("managed and system paths per OS", () => {
  it("uses each vendor's documented directory", () => {
    assert.equal(claudeManagedDir("linux", {}), "/etc/claude-code");
    assert.equal(claudeManagedDir("darwin", {}), "/Library/Application Support/ClaudeCode");
    assert.equal(claudeManagedDir("win32", {}), "C:\\Program Files\\ClaudeCode");
    assert.equal(claudeManagedDir("win32", { ProgramFiles: "D:\\PF" }), "D:\\PF\\ClaudeCode");
    assert.deepEqual(geminiSystemFiles("win32"), [
      "C:\\ProgramData\\gemini-cli\\system-defaults.json",
      "C:\\ProgramData\\gemini-cli\\settings.json",
    ]);
  });
});

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-rule-positions-"));
  t.after(() => rmTemp(dir));
  return {
    write(relative: string, text: string | Buffer) {
      const file = join(dir, relative);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, text);
    },
    directory(relative: string) {
      mkdirSync(join(dir, relative), { recursive: true });
    },
    read() {
      return collectRules({
        root: join(dir, "repo"),
        home: join(dir, "home"),
        env: {},
        managedDirs: [],
        // Use a different system-settings path from the host's.
        platform: process.platform === "win32" ? "darwin" : "win32",
      }).filter(({ scope }) => scope !== "managed");
    },
  };
}

it("locates the parsed Claude rule at its effective array index", (t) => {
  const f = fixture(t);
  f.write(
    "repo/.claude/settings.local.json",
    [
      "{",
      '  "permissions": {"allow": ["Read(old)"]},',
      '  "permissio\\u006es": {',
      '    "allow": ["Read(overwritten)"],',
      '    "all\\u006fw": [',
      "      1,",
      '      "Read(public)"',
      "    ],",
      '    "ask": ["Write(notes)"],',
      '    "deny": ["Read(private)"]',
      "  }",
      "}",
    ].join("\r\n"),
  );
  assert.deepEqual(
    f.read().map(({ rule, kind, line }) => [rule, kind, line]),
    [
      ["allow: 1", "unparsed", undefined],
      ["Read(public)", "allow", 7],
      ["Write(notes)", "ask", 9],
      ["Read(private)", "deny", 10],
    ],
  );
});

it("locates Cursor, Gemini and Codex declarations while retaining their grants", (t) => {
  const f = fixture(t);
  f.write(
    "home/.cursor/cli-config.json",
    '{\n"permissions": {\n"allow": [\n"Shell(fixture)"\n]\n}\n}',
  );
  f.write("repo/.codex/rules/fixture.rules", '# Fixture\nprefix_rule(pattern=["echo"])\n');
  f.write(
    "repo/.gemini/settings.json",
    [
      "{",
      '  "tools": {',
      '    "allowed": [',
      '      "read_file(notes)"',
      "    ],",
      '    "exclude": ["write_file(private)"],',
      '    "autoAccept": true',
      "  },",
      '  "autoAccept": true,',
      '  "general": {"defaultApprovalMode": "auto_edit"}',
      "}",
    ].join("\n"),
  );
  assert.deepEqual(
    f.read().map(({ rule, grants, line }) => [rule, grants, line]),
    [
      ["prefix_rule: echo", ["Bash(echo:*)"], 2],
      ["Shell(fixture)", ["Bash(fixture:*)"], 4],
      ["read_file(notes)", ["Read(notes)"], 4],
      ["write_file(private)", ["Write(private)"], 6],
      ["tools.autoAccept: true", ["Read", "Glob", "Grep"], 7],
      ["autoAccept: true", ["Read", "Glob", "Grep"], 9],
      ["general.defaultApprovalMode: auto_edit", ["Edit"], 10],
    ],
  );
});

it("reports invalid UTF-8 stores without creating apparent configured rules", (t) => {
  const f = fixture(t);
  f.write(
    "repo/.claude/settings.json",
    Buffer.concat([
      Buffer.from('{"permissions":{"allow":["Read('),
      Buffer.from([255]),
      Buffer.from(')"]}}'),
    ]),
  );
  f.write(
    "repo/.codex/rules/fixture.rules",
    Buffer.concat([Buffer.from('prefix_rule(pattern=["'), Buffer.from([255]), Buffer.from('"])')]),
  );
  assert.deepEqual(
    f.read().map(({ harness, kind, line }) => [harness, kind, line]),
    [
      ["Claude Code", "unparsed", undefined],
      ["Codex", "unparsed", undefined],
    ],
  );
});

it("distinguishes an unreadable JSON store from an absent one", (t) => {
  const f = fixture(t);
  assert.deepEqual(f.read(), []);
  f.directory("repo/.claude/settings.json");
  assert.deepEqual(f.read(), [
    {
      harness: "Claude Code",
      scope: "project",
      file: ".claude/settings.json",
      rule: "file is not a JSON object",
      kind: "unparsed",
      grants: [],
    },
  ]);
});
