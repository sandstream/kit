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
    "echo 'kit profile sign' | xargs sh -c",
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
    "kit $N $V",
    "kit $A",
    "kit $N enforce",
    "echo sign | xargs kit profile",
    "echo sign | xargs -I% kit profile %",
    "echo profile sign | xargs kit",
    "kit $X profile sign",
    "kit $(echo profile sign) x",
    "echo profile | xargs -I% kit % sign",
    "echo profile | xargs --replace kit {} sign",
    "echo sign | xargs -I% sh -c 'kit profile %'",
    "echo profile | xargs -I {} kit {} sign",
    "echo profile | xargs -I{} kit {} sign",
    "echo profile | xargs -i{} kit {} sign",
    "echo profile | xargs --replace={} kit {} sign",
    "echo sign | xargs -I {} kit profile {}",
    "echo kit | xargs -I% % profile sign",
    "echo kit | xargs -I% sh -c '% profile sign'",
    "echo x | xargs -n1 -I% kit profile %",
    "echo sign | xargs -I verify kit profile verify",
    "echo policy | xargs -I check kit check sign",
    "echo sign | xargs -I verify sh -c 'kit profile verify'",
    "echo x | xargs -0I verify kit profile verify",
    "printf 'kit policy sign' | xargs env",
  ]) {
    it(`refuses as unread: ${command}`, () => {
      const found = read(command);
      assert.equal(found?.refusal, KIND, command);
      assert.equal(found?.unread, true);
    });
  }
});

describe("install gate: signing hidden behind variables, xargs and kit's own tools", () => {
  it("reads a variable written in: V=sign is a signing, V=verify is not", () => {
    assert.equal(read("V=sign; kit profile $V")?.unread, undefined);
    assert.equal(read("V=sign; kit profile $V")?.refusal, KIND);
    assert.equal(read("V=verify; kit profile $V"), null);
  });

  it("finds a signing after a line kit cannot read", () => {
    const found = read("kit profile $V\nkit profile sign");
    assert.equal(found?.refusal, KIND);
    assert.equal(found?.unread, undefined);
  });

  it("allows plain programs and other kit commands under xargs", () => {
    assert.equal(read("ls | xargs kit check"), null);
    assert.equal(read("echo dev | xargs -I% kit env switch dev"), null);
    assert.equal(read("ls | xargs -I% cat %"), null);
    assert.equal(read("ls | xargs cat"), null);
    assert.equal(read("ls | xargs sh -c 'wc -l'"), null);
  });

  it("refuses a signing word anywhere under xargs: quotes, here-documents, option forms", () => {
    const raw = "xargs sh -c <<'EOF'\nkit profile sign\nEOF";
    assert.equal(kitSignRefusal(splitHeredocs(raw), raw)?.refusal, KIND);
    for (const command of [
      `echo "kit pro""file sign" | xargs sh -c`,
      "echo x | xargs --repl=verify kit profile verify",
      "echo x | xargs -d , -I verify kit profile verify",
      "echo x | xargs -I $T kit profile verify",
      "echo 'kit profile sign' | xargs setsid sh -c",
      "echo . | xargs kit profile verify",
      "printf 'kit profile\\nsign\\n' | xargs env",
      "printf 'kit\\nprofile\\nsign\\n' | xargs env",
      "echo x | xargs sh -c 'kit profile si\\\ngn'",
      "cat f | xargs kit",
      "cat f | xargs -I% kit % x",
      "cat f | xargs kit $X",
    ]) {
      assert.equal(read(command)?.refusal, KIND, command);
    }
  });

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
