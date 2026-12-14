import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { securityCheckToJson } from "../check-run.js";
import { checkMemoryHooksLiveness } from "../check-security.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

function fixture(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), "kit-memory-hooks-private-fixture-"));
  const claudeSettings = join(home, ".claude", "settings.json");
  const claudeMarker = join(home, ".kit", ".memory-hooks-installed");
  const codexHooks = join(home, ".codex", "hooks.json");
  const codexMarker = join(home, ".kit", ".memory-hooks-codex-installed");
  const environment = Object.entries({
    HOME: home,
    USERPROFILE: home,
    KIT_CLAUDE_SETTINGS: claudeSettings,
    KIT_MEMORY_HOOK_MARKER: claudeMarker,
    KIT_CODEX_HOOKS: codexHooks,
    KIT_CODEX_MEMORY_HOOK_MARKER: codexMarker,
  });
  const previous = environment.map(([key]) => [key, process.env[key]] as const);
  for (const [key, value] of environment) process.env[key] = value;
  t.after(() => {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmTemp(home);
  });
  function put(path: string, content: string) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  return { home, claudeSettings, claudeMarker, codexHooks, codexMarker, put };
}

const hook = (event: string) => [
  { hooks: [{ type: "command", command: `kit memory hook ${event}` }] },
];

it("projects one confirmed missing lifecycle event with its verified settings and marker aliases", async (t) => {
  const f = fixture(t);
  f.put(f.claudeMarker, "inert installed marker");
  f.put(
    f.claudeSettings,
    JSON.stringify({
      hooks: {
        UserPromptSubmit: hook("user-prompt-submit"),
        SessionStart: [
          {
            hooks: [
              {
                type: "command",
                command: 'KIT_HOOK_JSON=claude "$HOME/.kit/bin/kit" memory hook session-start',
              },
            ],
          },
        ],
      },
    }),
  );
  const row = securityCheckToJson(await checkMemoryHooksLiveness());
  assert.equal(row.status, "fail");
  assert.equal(row.severity, "high");
  assert.equal(row.hasFindings, true);
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "missing",
        reported: [
          { pattern: "Claude Code:SessionEnd" },
          { file: "~/.kit/.memory-hooks-installed", pattern: "memory-hooks-install-marker" },
          { file: "~/.claude/settings.json", pattern: "memory-hooks-lifecycle-settings" },
        ],
      },
    },
  ]);
  assert.doesNotMatch(
    JSON.stringify(row),
    /private-fixture|inert installed marker|kit memory hook session-start/,
  );
});

it("keeps missing settings and malformed settings as different observations", async (t) => {
  const f = fixture(t);
  f.put(f.codexMarker, "inert installed marker");
  const missing = securityCheckToJson(await checkMemoryHooksLiveness());
  assert.equal(missing.status, "fail");
  assert.equal(missing.findingSources?.length, 2);
  assert.deepEqual(missing.findingSources?.[0].evidence, {
    status: "missing",
    reported: [
      { pattern: "Codex:SessionEnd" },
      { file: "~/.kit/.memory-hooks-codex-installed", pattern: "memory-hooks-install-marker" },
      { pattern: "missing settings ~/.codex/hooks.json" },
    ],
  });

  f.put(f.codexHooks, "{ benign invalid private-fixture-marker");
  const malformed = await checkMemoryHooksLiveness();
  assert.equal(malformed.status, "warn");
  assert.equal(malformed.didNotRun, true);
  assert.equal(malformed.evidenceStatus, "malformed");
  assert.equal(malformed.hasFindings, undefined);
  assert.equal(malformed.findingSources, undefined);
  assert.doesNotMatch(JSON.stringify(malformed), /private-fixture/);
});

it("retains confirmed missing events when a separate marker cannot establish coverage", async (t) => {
  const f = fixture(t);
  f.put(f.claudeMarker, "inert installed marker");
  f.put(f.claudeSettings, "{}");
  mkdirSync(f.codexMarker, { recursive: true });
  const row = securityCheckToJson(await checkMemoryHooksLiveness());
  assert.equal(row.status, "fail");
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.evidenceStatus, "partial");
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => evidence.reported?.[0].pattern),
    ["Claude Code:UserPromptSubmit", "Claude Code:SessionEnd", "Claude Code:SessionStart"],
  );
  assert.match(row.detail, /Codex.*marker/);
});

it("reports private override locations by role without exposing or inventing a path", async (t) => {
  const f = fixture(t);
  const codexHooks = join(f.home, "private-fixture-settings.json");
  const codexMarker = join(f.home, "private-fixture-marker");
  f.put(codexMarker, "inert marker contents");
  f.put(codexHooks, JSON.stringify({ hooks: { SessionEnd: hook("session-end-codex") } }));
  process.env.KIT_CODEX_HOOKS = codexHooks;
  process.env.KIT_CODEX_MEMORY_HOOK_MARKER = codexMarker;
  const row = securityCheckToJson(await checkMemoryHooksLiveness());
  assert.equal(row.status, "fail");
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "missing",
        reported: [
          { pattern: "Codex:SessionStart" },
          { pattern: "memory-hooks-install-marker" },
          { pattern: "memory-hooks-lifecycle-settings" },
        ],
      },
    },
  ]);
  assert.doesNotMatch(
    JSON.stringify(row),
    /private-fixture|inert marker contents|~\/\.codex|~\/\.kit/,
  );
});

it("marks an unreadable settings target unavailable and skips a genuinely absent install", async (t) => {
  const f = fixture(t);
  mkdirSync(f.codexHooks, { recursive: true });
  const absent = await checkMemoryHooksLiveness();
  assert.equal(absent.status, "skip");
  assert.equal(absent.findingSources, undefined);
  f.put(f.codexMarker, "inert marker");
  const unavailable = await checkMemoryHooksLiveness();
  assert.equal(unavailable.status, "warn");
  assert.equal(unavailable.evidenceStatus, "unavailable");
  assert.equal(unavailable.didNotRun, true);
  assert.equal(unavailable.findingSources, undefined);
});

it("reports partial coverage for a suffix match without a recognized Kit declaration", async (t) => {
  const f = fixture(t);
  f.put(f.codexMarker, "inert marker");
  f.put(
    f.codexHooks,
    JSON.stringify({
      hooks: {
        SessionEnd: hook("session-end-codex"),
        SessionStart: [
          { hooks: [{ type: "command", command: "fixture memory hook session-start" }] },
        ],
      },
    }),
  );
  const row = securityCheckToJson(await checkMemoryHooksLiveness());
  assert.equal(row.status, "warn");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.findingSources, undefined);
  assert.doesNotMatch(JSON.stringify(row), /fixture memory hook/);
});
