/**
 * An agent cannot switch the project to production (owner decision 2026-12-22). Measured on main
 * before this change: the commands of REFUSED passed `gate-bash` with exit 0, except those that set
 * `KIT_NON_INTERACTIVE=1`, and with `--non-interactive` or `CI=1` the switch was made.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KNOWN_ENVS } from "./env-switch.js";
import { activeEnvWriteRefusal } from "./gate-self-protect.js";
import { decideBashGate } from "./install-gate.js";
import { argvSwitchRefusal, OTHERS, PRODUCTION } from "./install-gate-env-switch.js";
import { createTestClient } from "./mcp-server.test-support.js";

const CLASS = "switches to production";

const REFUSED = [
  "kit env switch prod",
  "kit env switch prod --non-interactive",
  "kit env switch --non-interactive prod",
  "kit --non-interactive env switch prod",
  "kit --env dev env switch prod",
  "CI=1 kit env switch prod",
  "KIT_NON_INTERACTIVE=1 kit env switch prod",
  "echo y | kit env switch prod",
  "npx sandstream-kit env switch prod",
  "npx -p sandstream-kit kit env switch prod",
  "npm exec -- sandstream-kit env switch prod",
  "node dist/cli.js env switch prod",
  "kit.cmd env switch prod",
  "~/.kit/bin/kit env switch prod",
  '"$HOME/.kit/bin/kit" env switch prod',
  "bash -c 'kit env switch prod'",
  "eval 'kit env switch prod'",
  "powershell -Command 'kit env switch prod'",
  "x=$(kit env switch prod)",
  "kit env sw'i'tch pr''od",
  "E=prod; kit env switch $E",
  "K='node dist/cli.js'; $K env switch prod",
  "V=switch; kit env $V prod",
  "for e in dev prod; do kit env switch $e; done",
  "kit run -- kit env switch prod",
  "mise exec -- kit env switch prod",
  "script -qc 'kit env switch prod' /dev/null",
  "watch -n1 'kit env switch prod'",
  "watch -n 1 kit env switch prod",
  "unbuffer kit env switch prod",
  "expect -c 'spawn kit env switch prod'",
  "script -qc 'watch \"kit env switch prod\"' /dev/null",
  "timeout 5 kit env switch prod",
  "echo prod | xargs kit env switch",
  "xargs -I% kit env switch % < names",
  // What kit cannot read is refused when typed.
  "kit env switch $E",
  'kit env switch "$(cat name)"',
  "kit env $V prod",
  "bash -c 'kit env switch $E'",
  'bash -c "kit env switch $E"',
  // The file the switch writes.
  "echo '{}' > .kit/active-env.json",
  "cp other.json .kit/active-env.json",
  "sed -i s/dev/prod/ .kit/active-env.json",
];

const ALLOWED = [
  "kit env switch dev",
  "kit env switch staging --non-interactive",
  "npx sandstream-kit env switch dev",
  "E=dev; kit env switch $E",
  "for e in dev staging; do kit env switch $e; done",
  "echo dev | xargs -I% kit env switch dev",
  "kit env switch",
  "kit env current",
  "kit env diff --compare prod",
  "kit secrets --env prod",
  "kit memory search env switch prod",
  "git commit -m 'kit env switch prod'",
  "echo 'kit env switch prod'",
  "grep -rn 'env switch prod' src",
  "other env switch prod",
  `node check.mjs 'E=dev; bash -c "kit env switch $E"'`,
  "cat .kit/active-env.json",
];

const gate = (command: string, cwd?: string) =>
  decideBashGate(
    command,
    { runTriage: async (type, target) => ({ type, target, passed: true, output: "" }) },
    cwd,
  );

describe("gate-bash: an agent switching to production", () => {
  for (const command of REFUSED)
    it(`refuses ${command}`, async () => {
      const verdict = await gate(command);
      assert.equal(verdict.block, true);
      assert.equal(verdict.refusal, CLASS);
      assert.match(verdict.reason, /in their own terminal/);
    });

  for (const command of ALLOWED)
    it(`allows ${command}`, async () => {
      const verdict = await gate(command);
      assert.equal(verdict.block, false, verdict.reason);
      assert.equal(verdict.notice, undefined);
    });

  it("follows a long chain of carriers without running out of stack", () => {
    for (const carrier of ["watch script ", "kit run -- "]) {
      const words = carrier.repeat(5000).trim().split(" ");
      assert.match(argvSwitchRefusal([...words, "kit", "env", "switch", "prod"]) ?? "", /terminal/);
      assert.equal(argvSwitchRefusal([...words, "kit", "env", "switch", "dev"]), null);
    }
  });

  it("knows every environment the command takes, and which one is production", () => {
    assert.deepEqual([...OTHERS, ...PRODUCTION].sort(), [...KNOWN_ENVS].sort());
  });
});

describe("gate-bash: a switch to production in a script file", () => {
  let dir = "";
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-env-switch-"));
    writeFileSync(join(dir, "prod.sh"), "#!/bin/sh\necho a\nkit env switch prod\n");
    writeFileSync(join(dir, "any.sh"), '#!/bin/sh\nkit env switch "$1"\n');
    writeFileSync(join(dir, "dev.sh"), "#!/bin/sh\nkit env switch dev\n");
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  it("refuses the named switch", async () => {
    const verdict = await gate("bash prod.sh", dir);
    assert.equal(verdict.block, true);
    assert.equal(verdict.refusal, CLASS);
  });

  it("warns of a target it cannot read", async () => {
    const verdict = await gate("bash any.sh prod", dir);
    assert.equal(verdict.block, false);
    assert.match(verdict.notice ?? "", /environment kit cannot read/);
  });

  it("says nothing of dev", async () => {
    const verdict = await gate("bash dev.sh", dir);
    assert.equal(verdict.block, false);
    assert.equal(verdict.notice, undefined);
  });
});

describe("the same switch outside the shell tool", () => {
  it("reads the argument list kit_run would start", () => {
    assert.match(argvSwitchRefusal(["kit", "env", "switch", "prod"]) ?? "", /own terminal/);
    assert.match(argvSwitchRefusal(["sh", "-c", "kit env switch prod"]) ?? "", /own terminal/);
    assert.equal(argvSwitchRefusal(["kit", "env", "switch", "dev"]), null);
    assert.equal(argvSwitchRefusal(["echo", "kit env switch prod"]), null);
  });

  it("refuses it in kit_run before anything starts", async () => {
    const cwd = mkdtempSync(join(tmpdir(), "kit-env-switch-mcp-")); // it holds no dist/cli.js
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "kit_run",
        arguments: { command: "node dist/cli.js env switch prod", cwd },
      });
      const text = (result.content as { text: string }[])[0]!.text;
      assert.equal(result.isError, true);
      assert.match(text, /own terminal/);
    } finally {
      await cleanup();
      rmSync(cwd, { recursive: true, force: true });
    }
  });

  it("refuses a Write or Edit of the file the switch writes", () => {
    for (const path of ["/p/.kit/active-env.json", "C:\\p\\.kit\\active-env.json"])
      assert.match(activeEnvWriteRefusal(path) ?? "", /own terminal/);
    assert.equal(activeEnvWriteRefusal("/p/.kit/active-env.json.md"), null);
  });
});
