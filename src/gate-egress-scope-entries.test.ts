/**
 * `[scope].egress` and `[scope].sign` are allowlists with no deny syntax. An entry such as
 * `!registry.terraform.io` or `-releases.hashicorp.com` used to be signed without complaint and then
 * ignored by `checkEgress`, so curl and WebFetch to that host still passed `gate-egress` (exit 0) on
 * Claude Code and Codex while the person who wrote it believed it was blocked. The schema now
 * rejects any entry the matcher cannot match, with the reason: `kit profile sign` refuses, and the
 * gate, which loads the same profile, denies (fail-closed) instead of honouring a scope signed before.
 * Each case runs through the compiled CLI, with an empty temp HOME.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

function project(t: { after: (fn: () => void) => void }, scope: string) {
  const dir = mkdtempSync(join(tmpdir(), "kit-egress-entries-"));
  t.after(() => rmTemp(dir));
  mkdirSync(join(dir, ".home"));
  writeFileSync(join(dir, ".kit-profile.toml"), `version = 1\n[scope]\n${scope}\n`);
  const env = {
    ...process.env,
    HOME: join(dir, ".home"),
    USERPROFILE: join(dir, ".home"),
    KIT_NO_UPDATE_CHECK: "1",
    KIT_NO_DOWNLOAD: "1",
    KIT_AUDIT_ANCHOR: "0",
  };
  const run = (args: string[], input?: string) => {
    const r = spawnSync(process.execPath, [CLI, ...args], {
      cwd: dir,
      input,
      encoding: "utf-8",
      env,
      timeout: 60_000,
    });
    return { status: r.status, out: `${r.stdout}${r.stderr}` };
  };
  const id = run(["identity", "init"]);
  assert.equal(id.status, 0, id.out);
  return { dir, run };
}

const claudeBash = (cwd: string, command: string) => ({
  session_id: "cc-session",
  transcript_path: join(cwd, "t.jsonl"),
  cwd,
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command },
});
const claudeFetch = (cwd: string, url: string) => ({
  session_id: "cc-session",
  transcript_path: join(cwd, "t.jsonl"),
  cwd,
  hook_event_name: "PreToolUse",
  tool_name: "WebFetch",
  tool_input: { url, prompt: "read" },
});
const codexBash = (cwd: string, command: string | string[]) => ({
  session_id: "codex-session",
  transcript_path: null,
  cwd,
  hook_event_name: "PreToolUse",
  model: "gpt-5-codex",
  permission_mode: "default",
  turn_id: "turn-1",
  tool_name: "Bash",
  tool_use_id: "call-1",
  tool_input: { command },
});

const payloads = (dir: string) =>
  [
    ["Claude Code Bash", claudeBash(dir, "curl -s https://registry.terraform.io/v1/providers")],
    ["Claude Code WebFetch", claudeFetch(dir, "https://registry.terraform.io/v1/providers")],
    ["Codex string", codexBash(dir, "curl -s https://registry.terraform.io/v1/providers")],
    ["Codex argv", codexBash(dir, ["bash", "-lc", "curl -s https://registry.terraform.io/x"])],
  ] as const;

const DENY_SCOPE = `egress = ["github.com", ".terraform.io", "!registry.terraform.io", "-releases.hashicorp.com"]`;

describe("[scope] host lists accept only entries the egress matcher can match", () => {
  it("kit profile sign refuses a `!host` egress entry and says the scope is an allowlist", (t) => {
    const p = project(t, DENY_SCOPE);
    const sign = p.run(["profile", "sign"]);
    assert.notEqual(sign.status, 0, sign.out);
    assert.match(
      sign.out,
      /scope\.egress\.2: "!registry\.terraform\.io" is not a host or a \.suffix/,
    );
    assert.match(sign.out, /allowlist with no deny entries: to block a host, remove it/);
  });

  it("kit profile sign refuses a `-host` sign entry too", (t) => {
    const p = project(t, `egress = ["github.com"]\nsign = ["-api.acme.com"]`);
    const sign = p.run(["profile", "sign"]);
    assert.notEqual(sign.status, 0, sign.out);
    assert.match(sign.out, /scope\.sign\.0: "-api\.acme\.com" is not a host or a \.suffix/);
  });

  it("gate-egress denies on Claude Code and Codex instead of passing the 'blocked' host", (t) => {
    const p = project(t, DENY_SCOPE);
    p.run(["profile", "sign"]);
    for (const [name, payload] of payloads(p.dir)) {
      const r = p.run(["gate-egress"], JSON.stringify(payload));
      assert.equal(r.status, 2, `${name}: ${r.out}`);
      // The deny names the host as a whole token (a list of hosts separated by spaces or commas).
      const tokens = r.out.split(/[\s,]+/);
      assert.ok(
        tokens.some((w) => w === "registry.terraform.io"),
        `${name}: ${r.out}`,
      );
    }
  });

  it("the incident move works: dropping the host from the allowlist blocks it", (t) => {
    const p = project(t, `egress = ["github.com", ".terraform.io"]`);
    assert.equal(p.run(["profile", "sign"]).status, 0);
    for (const [name, payload] of payloads(p.dir)) {
      assert.equal(p.run(["gate-egress"], JSON.stringify(payload)).status, 0, name);
    }
    writeFileSync(
      join(p.dir, ".kit-profile.toml"),
      `version = 1\n[scope]\negress = ["github.com"]\n`,
    );
    const resign = p.run(["profile", "sign"]);
    assert.equal(resign.status, 0, resign.out);
    for (const [name, payload] of payloads(p.dir)) {
      const r = p.run(["gate-egress"], JSON.stringify(payload));
      assert.equal(r.status, 2, `${name}: ${r.out}`);
    }
  });
});
