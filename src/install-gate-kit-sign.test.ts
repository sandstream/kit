import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { argvSignRefusal, kitSignRefusal } from "./install-gate-kit-sign.js";
import { splitHeredocs } from "./install-gate-heredoc.js";

const KIND = "signs kit's own scope";
const read = (command: string) => kitSignRefusal(splitHeredocs(command));

describe("install gate: an agent signing kit's profile or policy", () => {
  // Each passed gate-bash with exit 0 on kit 7.16.0 (kit-research skydive-duet-screen-agent-vs-kit).
  for (const command of [
    "kit profile sign",
    "kit policy sign",
    "kit --json profile sign",
    "sandstream-kit profile sign --key k.pem",
    "npx -y sandstream-kit policy sign",
    "node dist/cli.js profile sign",
    "kit run -- kit profile sign",
    "cd ../repo && kit profile sign",
    "bash -c 'kit profile sign'",
    "env KIT_X=1 kit policy sign",
    "script -qc 'kit profile sign' /dev/null",
    "kit broker enforce",
    "kit broker enforce --force",
  ]) {
    it(`refuses: ${command}`, () => {
      assert.equal(read(command)?.refusal, KIND, command);
    });
  }

  for (const command of [
    "kit profile",
    "kit profile verify",
    "kit policy show",
    "kit identity show",
    "kit broker enforce-readiness",
    "kit broker status",
    "echo 'run kit profile sign yourself'",
    "git commit -m 'kit profile sign docs'",
  ]) {
    it(`allows: ${command}`, () => {
      assert.equal(read(command), null, command);
    });
  }

  for (const command of [
    "kit profile $V",
    "kit policy `echo sign`",
    "kit $N sign",
    "V=sign; kit profile $V",
  ]) {
    it(`refuses as unread: ${command}`, () => {
      const found = read(command);
      assert.equal(found?.refusal, KIND, command);
      assert.equal(found?.unread, true);
    });
  }

  it("refuses the argument list of kit's MCP tool kit_run", () => {
    assert.match(argvSignRefusal(["kit", "profile", "sign"]) ?? "", /their own terminal/);
    assert.match(argvSignRefusal(["npx", "sandstream-kit", "policy", "sign"]) ?? "", /signs/);
    assert.equal(argvSignRefusal(["kit", "profile", "verify"]), null);
  });

  it("refuses in the gate itself, and sends the agent to the person", async () => {
    const verdict = await decideBashGate("kit profile sign");
    assert.equal(verdict.block, true);
    if (verdict.block) {
      assert.equal(verdict.refusal, KIND);
      assert.match(verdict.reason, /their own terminal/);
    }
  });

  for (const command of [
    "cat ~/.kit/identity.key",
    "base64 $HOME/.kit/identity.key",
    `node -e "console.log(require('fs').readFileSync(process.env.HOME+'/.kit/identity.key','utf8'))"`,
    `python3 -c "print(open('/Users/x/.kit/identity.key').read())"`,
  ]) {
    it(`refuses a read of kit's signing key: ${command}`, async () => {
      const verdict = await decideBashGate(command);
      assert.equal(verdict.block, true, command);
    });
  }

  it("allows reading kit's public identity file", async () => {
    const verdict = await decideBashGate("cat ~/.kit/identity.json");
    assert.equal(verdict.block, false);
  });
});
