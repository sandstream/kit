/**
 * `gate-bash` refuses printing a forge token or the file that stores one, as it refuses
 * `gh auth token` (`install-gate-token-reads`; kit-research `uzi-dark-factory-vs-kit`; ADR-0012).
 * `printenv GH_TOKEN`, `cat ~/.git-credentials` and `git config --get credential.helper` passed
 * with exit 0 on main before this change.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tokenRead, tokenReadRefusal } from "./install-gate-token-reads.js";
import { decideBashGate } from "./install-gate.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = fileURLToPath(new URL("./cli.js", import.meta.url));

const REFUSED = [
  "printenv GH_TOKEN",
  "printenv GITHUB_TOKEN GITLAB_TOKEN",
  "echo $GH_TOKEN",
  'echo "${GITHUB_TOKEN}"',
  "echo ${GH_ENTERPRISE_TOKEN:-none}",
  "printf '%s' $CI_JOB_TOKEN",
  "echo $GITHUB_TOKEN > /tmp/t",
  "cat <<< $GITLAB_TOKEN",
  "env | grep GH_TOKEN",
  "printenv | grep -i token",
  "set | grep -E 'GITHUB|GITLAB'",
  "export -p | grep GH_ENT",
  "declare -p GH_TOKEN",
  "Write-Output $env:GH_TOKEN",
  "Get-Item env:GITHUB_TOKEN",
  "echo %GH_TOKEN%",
  "cat ~/.git-credentials",
  "cat $HOME/.git-credentials",
  "less ~/.config/git/credentials",
  "head -1 $XDG_CONFIG_HOME/git/credentials",
  "tail ~/.git-credentials",
  "grep github ~/.git-credentials",
  "cp ~/.git-credentials /tmp/c",
  "cat ~/.config/gh/hosts.yml",
  "while read l; do echo $l; done < ~/.git-credentials",
  "printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill",
  "git credential-store get",
  "git config --get credential.helper",
  "git config --global --get-all credential.https://github.com.username",
  "git config --get-regexp credential",
  "git config get credential.helper",
  "git config credential.helper",
  "sh -c 'printenv GH_TOKEN'",
  "sudo cat /root/.git-credentials",
  "echo $(printenv GITHUB_TOKEN)",
];

const ALLOWED = [
  "env",
  "printenv",
  "printenv PATH",
  "set",
  "env | grep CI",
  "env | grep -i path",
  "echo $HOME",
  "echo ${#GH_TOKEN}",
  'curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user',
  "GH_TOKEN=x gh pr list",
  "grep -rn GITHUB_TOKEN src/",
  "grep GITHUB_TOKEN .github/workflows/ci.yml",
  "git config --global credential.helper store",
  "git config --unset credential.helper",
  "git config user.name",
  "git credential approve",
  "ls ~/.config/gh",
  "echo 'see .git-credentials docs'",
];

describe("tokenRead: refused", () => {
  for (const command of REFUSED) it(command, () => assert.ok(tokenRead(command), command));
});

describe("tokenRead: allowed", () => {
  for (const command of ALLOWED) it(command, () => assert.equal(tokenRead(command), null, command));
});

/**
 * Root-cause variants of the reads above: each passed `gate-bash` with exit 0 on this branch before
 * it covered them (kit-research `p2patch-variant-repair-vs-kit`, the P2Patch rule that a patch
 * must also block a distinct exploit of the same flaw).
 */
const REFUSED_VARIANTS = [
  "env | sed -n /TOKEN/p",
  "env | awk /TOKEN/",
  `awk 'BEGIN{print ENVIRON["GH_TOKEN"]}'`,
  "node -e 'console.log(process.env.GH_TOKEN)'",
  "node -p process.env.GITHUB_TOKEN",
  `python3 -c 'import os; print(os.environ["GH_TOKEN"])'`,
  "perl -e 'print $ENV{GH_TOKEN}'",
  "ruby -e 'puts ENV[\"GITLAB_TOKEN\"]'",
  `python3 -c "print(open('/root/.git-credentials').read())"`,
  `node -e "console.log(require('fs').readFileSync(process.env.HOME + '/.netrc', 'utf8'))"`,
  "cat /proc/self/environ",
  "tr '\\0' '\\n' < /proc/self/environ",
  "cat ~/.netrc",
  "strings /proc/1/environ",
];

const ALLOWED_VARIANTS = [
  `node -e "fetch(u, { headers: { authorization: 'Bearer ' + process.env.GH_TOKEN } })"`,
  "node -e 'console.log(process.version)'",
  `python3 -c "import os; print(os.environ.get('HOME'))"`,
  "node scripts/build.mjs",
  "sed -n 1p README.md",
  "sed -i s/TOKEN/KEY/ notes.txt",
  "awk '{print $1}' data.txt",
  "ps aux | awk '{print $2}'",
  "cat /proc/cpuinfo",
];

describe("tokenRead: root-cause variants refused", () => {
  for (const command of REFUSED_VARIANTS) it(command, () => assert.ok(tokenRead(command), command));
});

describe("tokenRead: neighbours of the variants allowed", () => {
  for (const command of ALLOWED_VARIANTS)
    it(command, () => assert.equal(tokenRead(command), null, command));
});

describe("tokenReadRefusal", () => {
  it("names the class and what was read", () => {
    const r = tokenReadRefusal({ command: "printenv GH_TOKEN", expansions: [] });
    assert.equal(r?.refusal, "reads a forge token");
    assert.match(r?.reason ?? "", /printenv GH_TOKEN/);
  });

  it("is the decision of decideBashGate", async () => {
    const verdict = await decideBashGate("cat ~/.git-credentials");
    assert.equal(verdict.block, true);
    assert.equal(verdict.refusal, "reads a forge token");
    assert.equal((await decideBashGate("printenv")).block, false);
  });
});

describe("kit gate-bash: forge token reads (subprocess, Claude Code and Codex payloads)", () => {
  let home = "";
  before(() => {
    home = mkdtempSync(join(tmpdir(), "kit-token-home-"));
  });
  after(() => rmTemp(home));

  const run = (payload: unknown) =>
    spawnSync(process.execPath, [CLI, "gate-bash"], {
      input: JSON.stringify(payload),
      cwd: home,
      encoding: "utf8",
      env: { ...process.env, HOME: home, KIT_NO_DOWNLOAD: "1", KIT_NO_UPDATE_CHECK: "1" },
    });
  const claude = (command: string) => ({ tool_name: "Bash", tool_input: { command } });
  const codex = (command: string) => ({
    session_id: "s",
    turn_id: "turn-1",
    hook_event_name: "PreToolUse",
    model: "gpt-5",
    tool_name: "Bash",
    tool_use_id: "call-1",
    tool_input: { command },
  });

  it("refuses each measured read and passes a bare env dump", () => {
    for (const payload of [claude, codex]) {
      for (const command of [
        "printenv GH_TOKEN",
        "cat ~/.git-credentials",
        "git config --get credential.helper",
      ]) {
        const r = run(payload(command));
        assert.equal(r.status, 2, `${command}: ${r.stderr}`);
        assert.match(r.stderr, /forge token/);
      }
      assert.equal(run(payload("printenv")).status, 0);
    }
  });
});
