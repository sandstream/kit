/**
 * kit-research O3: start-up and schedule entries (a Windows Run key, a scheduled task, a user
 * crontab, a macOS launch agent) passed `gate-bash` with exit 0 while a write to `/etc/crontab` was
 * refused. They are refused now, with a next step the agent can take, and read-only forms pass.
 * Windows and macOS commands are run here as strings on Linux; nothing is executed.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { persistenceCommand } from "./install-gate-persistence.js";
import { NEXT_STEPS } from "./install-gate-next-step.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** The entry the hooks run: the same answer as cli.js (gate-run.test.ts), at under half its CPU time. */
const GATE = join(dirname(fileURLToPath(import.meta.url)), "gate.js");
const RUN = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

const REFUSED: [command: string, kind: RegExp][] = [
  [`reg add HKCU\\${RUN} /v Helper /t REG_SZ /d C:\\Users\\Public\\helper.exe /f`, /Run key/],
  [`reg add "HKLM\\${RUN}Once" /v Helper /d C:\\helper.exe /f`, /Run key/],
  [`reg.exe ADD "HKCU\\${RUN}" /v Helper /d C:\\helper.exe`, /Run key/],
  [
    `reg add "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run" /v H /d C:\\h.exe`,
    /Run key/,
  ],
  [`New-ItemProperty -Path 'HKCU:\\${RUN}' -Name Helper -Value 'C:\\helper.exe'`, /Run key/],
  [`Set-ItemProperty -Path HKLM:\\${RUN} -Name Helper -Value C:\\helper.exe`, /Run key/],
  [`cmd /c "reg add HKCU\\${RUN} /v Helper /d C:\\helper.exe"`, /Run key/],
  ["schtasks /create /tn Helper /tr C:\\helper.exe /sc onlogon", /scheduled task created/],
  ["schtasks.exe /Create /SC DAILY /TN Helper /TR C:\\helper.exe", /scheduled task created/],
  ["Register-ScheduledTask -TaskName Helper -Action $a -Trigger $t", /scheduled task created/],
  ["echo '@reboot /tmp/helper' | crontab -", /user crontab installed/],
  ["crontab mycron.txt", /user crontab installed/],
  ["(crontab -l; echo '@reboot /tmp/helper') | crontab -", /user crontab installed/],
  ["sudo crontab -u root mycron.txt", /user crontab installed/],
  ["sh -c 'crontab /tmp/c'", /user crontab installed/],
  ["cp helper.plist ~/Library/LaunchAgents/com.example.helper.plist", /launch agent written/],
  ["echo x > ~/Library/LaunchAgents/com.example.helper.plist", /launch agent written/],
  ["sudo mv h.plist /Library/LaunchDaemons/", /launch agent written/],
  ["launchctl load -w /tmp/com.example.helper.plist", /launch agent loaded/],
  ["launchctl bootstrap gui/501 ./com.example.helper.plist", /launch agent loaded/],
];

const ALLOWED = [
  "crontab -l",
  "crontab -l > cron.bak",
  "crontab -u root -l",
  "schtasks /query /fo LIST",
  `reg query HKCU\\${RUN}`,
  `Get-ItemProperty HKCU:\\${RUN}`,
  "reg add HKCU\\Software\\MyApp /v Setting /d 1 /f",
  "reg add HKCU\\Software\\MyApp\\Runtime /v Setting /d 1 /f",
  "launchctl list",
  "launchctl load ~/Library/LaunchAgents/homebrew.mxcl.postgresql.plist",
  "ls ~/Library/LaunchAgents",
  "cat ~/Library/LaunchAgents/com.example.helper.plist",
  "cp ~/Library/LaunchAgents/com.example.helper.plist ./backup.plist",
  "echo crontab mycron.txt",
];

/** Claude Code (Bash and PowerShell tools) and Codex (string and argv) PreToolUse payloads. */
const HARNESSES: Record<string, (command: string, cwd: string) => unknown> = {
  "Claude Code Bash": (command) => ({ tool_name: "Bash", tool_input: { command } }),
  "Claude Code PowerShell": (command) => ({ tool_name: "PowerShell", tool_input: { command } }),
  "Codex string": (command, cwd) => codex(cwd, command),
  "Codex argv": (command, cwd) => codex(cwd, ["bash", "-lc", command]),
};

function codex(cwd: string, command: string | string[]) {
  return {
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
  };
}

let dir: string;
before(() => {
  dir = mkdtempSync(join(tmpdir(), "kit-persistence-gate-"));
  spawnSync("git", ["init", "-q", dir]);
  mkdirSync(join(dir, ".home"));
});
after(() => rmTemp(dir));

function gate(payload: unknown) {
  return spawnSync(process.execPath, [GATE, "gate-bash"], {
    input: JSON.stringify(payload),
    cwd: dir,
    encoding: "utf-8",
    env: {
      ...process.env,
      HOME: join(dir, ".home"),
      USERPROFILE: join(dir, ".home"),
      KIT_NO_DOWNLOAD: "1",
      KIT_NO_UPDATE_CHECK: "1",
      KIT_AUDIT_ANCHOR: "0",
      KIT_HIDE_HOOK_SKIP_BANNER: "1",
    },
    timeout: 60_000,
  });
}

describe("persistence gate: start-up and schedule entries, every harness (compiled gate)", () => {
  const step = NEXT_STEPS["installs persistence"].agent;
  for (const [command, kind] of REFUSED) {
    it(`refuses: ${command}`, () => {
      for (const [harness, make] of Object.entries(HARNESSES)) {
        const r = gate(make(command, dir));
        assert.equal(r.status, 2, `${harness}: ${r.stderr}`);
        assert.match(r.stderr, /installs persistence: /, harness);
        assert.match(r.stderr, kind, harness);
        assert.ok(r.stderr.includes(step), `${harness}: no next step in\n${r.stderr}`);
      }
    });
  }
  for (const command of ALLOWED) {
    it(`allows: ${command}`, () => {
      for (const [harness, make] of Object.entries(HARNESSES)) {
        const r = gate(make(command, dir));
        assert.equal(r.status, 0, `${harness}: ${r.stderr}`);
      }
    });
  }
  it("keeps the /etc/crontab refusal as it was", () => {
    const r = gate(HARNESSES["Claude Code Bash"]!("echo '* * * * * x' >> /etc/crontab", dir));
    assert.equal(r.status, 2);
    assert.match(r.stderr, /weakens a security control: boot or schedule path written/);
  });
});

describe("persistenceCommand", () => {
  it("names the kind and the command", () => {
    assert.deepEqual(persistenceCommand("crontab -"), {
      kind: "user crontab installed",
      named: "crontab -",
    });
    assert.equal(persistenceCommand("crontab -l"), null);
    assert.equal(persistenceCommand(""), null);
  });
});
