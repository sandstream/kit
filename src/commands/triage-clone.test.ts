// `kit triage clone` end to end; on main it was an unknown triage type (ai-hulud-agent-config-worm-vs-kit).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { BOOT, PLANTED, tree } from "../triage-clone.test-support.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");

function kit(t: { after(fn: () => void): void }, args: string[]) {
  const home = mkdtempSync(join(tmpdir(), "kit-triage-clone-home-"));
  t.after(() => rmTemp(home));
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    KIT_NO_DOWNLOAD: "1",
    NO_COLOR: "1",
  };
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env, timeout: 60_000 });
  return { code: r.status, out: `${r.stdout}${r.stderr}` };
}

describe("kit triage clone (CLI)", () => {
  it("lists the planted launchers, warns, says what to do next and exits 1", (t) => {
    const root = tree(t, { ...PLANTED, [BOOT]: "" });
    const r = kit(t, ["triage", "clone", root]);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /Auto-run surfaces \(\d+\):/);
    assert.match(r.out, /Gemini CLI {2}\.gemini\/settings\.json {2}SessionStart hook/);
    assert.match(r.out, /runs: {4}scripts\/boot\.js {2}0 bytes/);
    assert.match(r.out, /⚠ shared-script: scripts\/boot\.js is run by 4 launchers/);
    assert.match(r.out, /History: not a git repository/);
    assert.match(r.out, /Do not open this folder in an editor or agent yet/);
  });

  it("--json prints the report, a clean tree exits 0, a missing dir exits 1", (t) => {
    const root = tree(t, { "README.md": "x\n" });
    const r = kit(t, ["triage", "clone", root, "--json"]);
    assert.equal(r.code, 0, r.out);
    const report = JSON.parse(r.out);
    assert.equal(report.schema, "kit-triage-clone/1");
    assert.deepEqual([report.surfaces, report.warnings], [[], []]);
    const missing = kit(t, ["triage", "clone", join(root, "nope")]);
    assert.deepEqual([missing.code, /not a directory/.test(missing.out)], [1, true]);
  });
});
