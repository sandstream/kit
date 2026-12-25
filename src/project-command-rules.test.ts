/** A project's own refused commands, and the matcher `ask_commands` shares with them. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "./config.js";
import { checkRefusalRules, matchesCommandRule } from "./project-command-rules.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const RULE = {
  command: "terraform apply",
  message: "Open a pull request; the pipeline applies it.",
  refused: ["terraform -chdir=prod apply"],
  allowed: ["terraform plan"],
};
const toml = (r: typeof RULE) =>
  `[[policy.refuse_commands]]\n${Object.entries(r)
    .map(([k, v]) => `${k} = ${JSON.stringify(v)}`)
    .join("\n")}\n`;

describe("matchesCommandRule", () => {
  it("reads through carriers and past options, which a prefix match did not", () => {
    for (const c of [
      "make release",
      "make -C sub release",
      "bash -c 'make release'",
      "sudo make release",
      "true && /usr/bin/make release V=1",
    ])
      assert.ok(matchesCommandRule(c, "make release"), c);
    for (const c of [
      "make test",
      "make test release",
      "echo make release",
      "git commit -m 'make release'",
    ])
      assert.ok(!matchesCommandRule(c, "make release"), c);
    assert.ok(matchesCommandRule("npm publish --tag x --force", "npm publish --force"));
    assert.ok(!matchesCommandRule("npm publish", "npm publish --force"));
  });
});

describe("refuse_commands", () => {
  it("fails kit check when a case no longer comes out as written", () => {
    assert.equal(checkRefusalRules(undefined), null);
    assert.equal(checkRefusalRules([RULE])?.status, "pass");
    const typo = checkRefusalRules([{ ...RULE, command: "terraform aply" }]);
    assert.equal(typo?.status, "fail");
    assert.match(typo?.detail ?? "", /"terraform -chdir=prod apply" should be refused and is not/);
    const wide = checkRefusalRules([{ ...RULE, command: "terraform" }]);
    assert.match(wide?.detail ?? "", /"terraform plan" should pass and is refused/);
  });

  it("does not load without a case on both sides, and refuses with the project's message", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rules-"));
    const file = join(dir, ".kit.toml");
    const cli = join(import.meta.dirname, "cli.js");
    const gate = (command: string) =>
      spawnSync(process.execPath, [cli, "gate-bash"], {
        cwd: dir,
        encoding: "utf8",
        input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
        env: { ...process.env, HOME: dir, USERPROFILE: dir, KIT_NO_UPDATE_CHECK: "1" },
      });
    try {
      for (const side of ["refused", "allowed"]) {
        writeFileSync(file, toml({ ...RULE, [side]: [] }));
        await assert.rejects(loadConfig(file), side);
        assert.equal(gate("terraform plan").status, 2, "a broken rule file closes the gate");
      }
      writeFileSync(file, toml(RULE));
      const refused = gate("bash -c 'terraform apply'");
      assert.equal(refused.status, 2);
      assert.match(refused.stderr, /project's rule "terraform apply": Open a pull request/);
      assert.doesNotMatch(refused.stderr, /no person can be asked/);
      assert.equal(gate("terraform plan").status, 0);
    } finally {
      rmTemp(dir);
    }
  });
});
