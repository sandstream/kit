import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { adminHostWrite } from "./gate-admin-hosts.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const HOSTS = ["api.stripe.com", "*.admin.example"];
const URL_ = "https://api.stripe.com/v1/customers/c1";

const WRITES = [
  `curl -X DELETE ${URL_}`,
  `curl -sXPOST ${URL_}`,
  `curl --request=PATCH ${URL_}`,
  `curl -X "$M" ${URL_}`,
  `curl ${URL_} -d name=x`,
  `curl --json '{}' --url ${URL_}`,
  "curl -T f.json api.stripe.com/v1/files",
  "curl -X POST https://eu.admin.example/users",
  `wget --post-data=a=b ${URL_}`,
  `wget --method DELETE ${URL_}`,
  `http DELETE ${URL_}`,
  `xh ${URL_} name=x`,
  `Invoke-RestMethod -Method Post -Uri ${URL_}`,
  `sh -c 'curl -X POST ${URL_}'`,
  `ID=$(curl -d a=b ${URL_})`,
];

const PASSES = [
  `curl ${URL_}`,
  `curl -I ${URL_}`,
  `curl -X GET ${URL_}`,
  `curl -G -d limit=3 ${URL_}`,
  `http ${URL_} limit==3`,
  `wget ${URL_}`,
  `irm -Uri ${URL_}`,
  "curl -X POST https://other.example/hook",
  `curl -X POST https://other.example/hook -d ${URL_}`,
  "curl -X POST https://admin.example.other.example/users",
  `echo "curl -X POST ${URL_}"`,
];

/** `gate-bash` in a project with this `[policy]`, in Claude Code; `CI` set means nobody can answer. */
function gate(policy: string, command: string, ci: boolean) {
  const cwd = mkdtempSync(join(tmpdir(), "kit-admin-hosts-"));
  try {
    writeFileSync(join(cwd, ".kit.toml"), `[policy]\n${policy}\n`);
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: cwd,
      USERPROFILE: cwd,
      CLAUDE_PROJECT_DIR: cwd,
    };
    for (const k of ["CI", "KIT_NON_INTERACTIVE", "CLAUDE_CODE_HEADLESS", "GITHUB_ACTIONS"])
      delete env[k];
    if (ci) env.CI = "1";
    return spawnSync(process.execPath, [resolve(import.meta.dirname, "cli.js"), "gate-bash"], {
      cwd,
      env,
      input: JSON.stringify({
        hook_event_name: "PreToolUse",
        permission_mode: "default",
        tool_name: "Bash",
        tool_input: { command },
      }),
      encoding: "utf8",
    });
  } finally {
    rmTemp(cwd);
  }
}

describe("[policy].admin_hosts", () => {
  for (const command of WRITES) {
    it(`a write: ${command}`, () => assert.ok(adminHostWrite(command, HOSTS)));
  }
  for (const command of PASSES) {
    it(`not one: ${command}`, () => assert.equal(adminHostWrite(command, HOSTS), null));
  }

  it("asks the person, and refuses where nobody can answer", () => {
    const named = 'admin_hosts = ["api.stripe.com"]';
    const asked = gate(named, WRITES[0]!, false);
    assert.equal(asked.status, 0, asked.stderr);
    assert.match(asked.stdout, /"permissionDecision":"ask".*curl to api\.stripe\.com/);
    const alone = gate(named, WRITES[0]!, true);
    assert.equal(alone.status, 2, alone.stdout);
    assert.equal(gate(named, `curl ${URL_}`, true).status, 0);
  });

  it("refuses every command when an entry is not a host", () => {
    const run = gate('admin_hosts = ["https://api.stripe.com"]', "ls", false);
    assert.equal(run.status, 2, run.stdout);
    assert.match(run.stderr, /\.kit\.toml/);
  });
});
