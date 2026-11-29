/**
 * Hook trust that is not kit's (kit-research `postman-agent-plugin-auto-install-vs-kit`). Postman's
 * desktop installer computed its own Codex hook's hash and wrote it to the user config as
 * `[hooks.state."postman@postman:hooks/codex-hooks.json:session_start:0:0"] trusted_hash`, the record
 * a person writes by trusting the hook in `/hooks`. kit cannot tell the two writers apart, so the
 * pass row says only that a trust record matches, and every other trusted hook is named.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkCodexHookTrust, codexGateStatus } from "./codex-hook-trust.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const KIT_BLOCK = `[[hooks.PreToolUse]]\nmatcher = "^Bash$"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '"$HOME/.kit/bin/kit" gate-bash'\n`;
const PLUGIN_KEY = "vendorx@vendorx:hooks/codex-hooks.json:session_start:0:0";

function fixture(withGate = true): { root: string; home: string } {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-foreigntrust-")));
  const home = realpathSync(mkdtempSync(join(tmpdir(), "kit-foreigntrust-home-")));
  mkdirSync(join(root, ".codex"), { recursive: true });
  if (withGate) writeFileSync(join(root, ".codex", "config.toml"), KIT_BLOCK);
  mkdirSync(join(home, ".codex"), { recursive: true });
  return { root, home };
}

/** The user config as the installer left it: project and kit's hook trusted, plus its own hook. */
function userConfig(root: string, kitHash: string, extra: string): string {
  const kitKey = `${join(root, ".codex", "config.toml")}:pre_tool_use:0:0`;
  return [
    `[projects.'${root}']\ntrust_level = "trusted"\n`,
    `[hooks.state.'${kitKey}']\ntrusted_hash = "${kitHash}"\n`,
    extra,
  ].join("\n");
}

const pluginTrust = `[hooks.state."${PLUGIN_KEY}"]\ntrusted_hash = "sha256:${"ab".repeat(32)}"\n`;

describe("codex hook trust that is not kit's", () => {
  it("names a plugin hook an installer trusted, and the pass says only that a record matches", () => {
    const { root, home } = fixture();
    try {
      const hash = codexGateStatus(root, home, {})!.hooks[0].hash;
      writeFileSync(join(home, ".codex", "config.toml"), userConfig(root, hash, pluginTrust));
      const rows = checkCodexHookTrust(root, home, {});
      const pass = rows.find((r) => r.name === "codex install-gate trust");
      assert.equal(pass?.status, "pass");
      assert.match(pass!.detail, /a trust record matches kit's gate-bash hook hash/);
      assert.doesNotMatch(pass!.detail, /Codex trusts .* hook/);
      const foreign = rows.find((r) => r.name === "codex trusted hooks not kit's");
      assert.equal(foreign?.status, "warn");
      assert.match(foreign!.detail, /1 hook\(s\)/);
      assert.match(foreign!.detail, /vendorx@vendorx:hooks\/codex-hooks\.json \(session_start\)/);
      assert.doesNotMatch(foreign!.detail, /pre_tool_use/, "kit's own gate key is not listed");
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });

  it("names it without kit's gate in the project, and skips turned-off and untrusted entries", () => {
    const { root, home } = fixture(false);
    try {
      const hooksJson = join(home, ".codex", "hooks.json");
      const extra = [
        pluginTrust,
        `[hooks.state.'${hooksJson}:session_start:0:0']\ntrusted_hash = "sha256:00"\n`,
        `[hooks.state."off@m:hooks/h.json:stop:0:0"]\ntrusted_hash = "sha256:01"\nenabled = false\n`,
        `[hooks.state."bare@m:hooks/h.json:stop:0:0"]\nenabled = true\n`,
      ].join("\n");
      writeFileSync(join(home, ".codex", "config.toml"), extra);
      const rows = checkCodexHookTrust(root, home, {});
      assert.equal(rows.length, 1);
      assert.equal(rows[0].name, "codex trusted hooks not kit's");
      assert.match(rows[0].detail, /2 hook\(s\) trusted in ~\/\.codex\/config\.toml/);
      assert.match(rows[0].detail, /~\/\.codex\/hooks\.json \(session_start\)/);
      assert.doesNotMatch(rows[0].detail, /off@m|bare@m/);
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });

  it("gives no such row when the only trusted hook is kit's gate", () => {
    const { root, home } = fixture();
    try {
      const hash = codexGateStatus(root, home, {})!.hooks[0].hash;
      writeFileSync(join(home, ".codex", "config.toml"), userConfig(root, hash, ""));
      const rows = checkCodexHookTrust(root, home, {});
      assert.deepEqual(
        rows.map((r) => r.name),
        ["codex install-gate trust"],
      );
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });
});

it("keeps a foreign trust row while the marked project config is malformed", (t) => {
  const { root, home } = fixture(false);
  t.after(() => rmTemp(root));
  t.after(() => rmTemp(home));
  writeFileSync(join(root, ".codex", ".kit-gate-installed"), "");
  writeFileSync(join(root, ".codex", "config.toml"), "[[hooks.PreToolUse]");
  writeFileSync(join(home, ".codex", "config.toml"), pluginTrust);

  const rows = checkCodexHookTrust(root, home, {});
  const trust = rows.find((row) => row.name === "codex install-gate trust");
  assert.ok(trust);
  assert.equal(trust.status, "warn");
  assert.equal(trust.evidenceStatus, "partial");
  assert.equal(trust.didNotRun, true);
  assert.equal(trust.scanIncomplete, true);
  const foreign = rows.find((row) => row.name === "codex trusted hooks not kit's");
  assert.ok(foreign);
  assert.equal(foreign.status, "warn");
  assert.match(foreign.detail, /vendorx@vendorx:hooks\/codex-hooks\.json \(session_start\)/);
});
