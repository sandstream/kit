import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../cli-run.test-support.js";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { trailCommandRefusal } from "../trail-guard.js";

describe("kit agent-config --remove", () => {
  it("is refused in an agent session and without a terminal", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-remove-cmd-"));
    t.after(() => rmTemp(dir));
    const rules = "<!-- BEGIN kit (managed block — edit outside the markers, not inside) -->\nx\n";
    writeFileSync(join(dir, "CLAUDE.md"), rules);
    for (const [env, why] of [
      [{ CLAUDECODE: "1" }, /a Claude Code session may not take out the gates/],
      [{ CLAUDECODE: "", CODEX_THREAD_ID: "t" }, /a Codex session may not/],
      [{ CLAUDECODE: "", CODEX_THREAD_ID: "" }, /there is no terminal/],
    ] as const) {
      const r = await runCli(["agent-config", "--remove"], dir, { HOME: dir, ...env });
      assert.notEqual(r.exitCode, 0);
      assert.match(r.stderr, why);
      assert.doesNotMatch(r.stdout, /plan hash|gate-bash/, "no plan of what would be wired");
    }
    const user = await runCli(["agent-config", "--remove", "--user"], dir, { HOME: dir });
    assert.match(user.stderr, /--user does not go with --remove/);
    assert.equal(readFileSync(join(dir, "CLAUDE.md"), "utf8"), rules);
  });

  it("is refused by the gate", () => {
    for (const command of [
      "kit agent-config --remove",
      "npx sandstream-kit agent-config --remove",
      "node dist/cli.js agent-config --user --remove",
    ])
      assert.match(trailCommandRefusal(command, "/home/x") ?? "", /a person does that/, command);
    assert.equal(trailCommandRefusal("kit agent-config; git clean --remove", "/home/x"), null);
  });
});
