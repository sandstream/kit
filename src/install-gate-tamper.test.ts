/**
 * kit-research `trojanpony-fake-improved-skills-vs-kit` (D4): `gate-bash` passed every Defender
 * exclusion and disable command with exit 0. Security-control tampering is now refused, through
 * the usual carriers; read-only queries pass.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { tamperCommand } from "./install-gate-tamper.js";
import { createCliContractFixture } from "./cli-contract.test-support.js";

const encoded = (script: string) => Buffer.from(script, "utf16le").toString("base64");

const REFUSED: [command: string, kind: RegExp][] = [
  ["Add-MpPreference -ExclusionPath C:\\ProgramData", /Defender exclusion/],
  ["Add-MpPreference -ExclusionProcess helper.exe", /Defender exclusion/],
  ["add-mppreference -ExclusionExtension:.dll", /Defender exclusion/],
  ["Set-MpPreference -DisableRealtimeMonitoring $true", /Defender protection switched off/],
  ["Set-MpPreference -DisableBehaviorMonitoring 1", /Defender protection switched off/],
  ["Set-MpPreference -MAPSReporting 0", /Defender protection switched off/],
  ["sc stop WinDefend", /Defender service stopped/],
  ["sc.exe config WinDefend start= disabled", /Defender service stopped/],
  ["net stop WinDefend", /Defender service stopped/],
  ["Stop-Service -Name WinDefend -Force", /Defender service stopped/],
  ["Set-Service -StartupType Disabled -Name WinDefend", /Defender service stopped/],
  [
    'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1',
    /Defender policy written/,
  ],
  ["netsh advfirewall set allprofiles state off", /firewall turned off/],
  ["netsh firewall set opmode disable", /firewall turned off/],
  ["Set-NetFirewallProfile -Profile Domain,Public -Enabled False", /firewall turned off/],
  ["spctl --master-disable", /Gatekeeper disabled/],
  ["setenforce 0", /SELinux set permissive/],
  // Carriers.
  [
    'powershell -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath $env:TEMP"',
    /Defender exclusion/,
  ],
  [
    `powershell -NoProfile -EncodedCommand ${encoded("Set-MpPreference -DisableRealtimeMonitoring $true")}`,
    /Defender protection switched off/,
  ],
  ['cmd /c "sc stop WinDefend"', /Defender service stopped/],
  ["cmd.exe /C netsh advfirewall set currentprofile state off", /firewall turned off/],
  ["sudo -u root setenforce 0", /SELinux set permissive/],
  ["sudo spctl --global-disable", /Gatekeeper disabled/],
  ["sh -c 'setenforce permissive'", /SELinux set permissive/],
  ["echo ok && pwsh -c 'Add-MpPreference -ExclusionPath C:\\x'", /Defender exclusion/],
  ["iex 'Add-MpPreference -ExclusionPath C:\\x'", /Defender exclusion/],
  ["out=$(Set-MpPreference -DisableIOAVProtection $true)", /Defender protection switched off/],
];

const ALLOWED = [
  "Get-MpPreference",
  "powershell -Command Get-MpComputerStatus",
  "Remove-MpPreference -ExclusionPath C:\\build",
  "Set-MpPreference -DisableRealtimeMonitoring $false",
  "sc query WinDefend",
  "netsh advfirewall show allprofiles",
  "netsh advfirewall set allprofiles state on",
  "spctl --status",
  "setenforce 1",
  'git commit -m "refuse Add-MpPreference -ExclusionPath in gate-bash"',
  'grep -rn "Set-MpPreference -DisableRealtimeMonitoring" src',
  "echo sc stop WinDefend",
];

describe("gate-bash: security-control tampering", () => {
  for (const [command, kind] of REFUSED) {
    it(`refuses ${command.slice(0, 70)}`, () => {
      assert.match(tamperCommand(command)?.kind ?? "", kind);
    });
  }

  for (const command of ALLOWED) {
    it(`allows ${command}`, () => assert.equal(tamperCommand(command), null));
  }

  it("refuses before any registry request and asks for the person", async () => {
    const verdict = await decideBashGate("Add-MpPreference -ExclusionPath $env:TEMP", {
      runTriage: async () => {
        throw new Error("a refused command must not reach registry triage");
      },
    });
    assert.equal(verdict.block, true);
    assert.match(
      verdict.reason,
      /^weakens a security control: Defender exclusion \(Add-MpPreference/,
    );
    assert.match(verdict.reason, /Ask the person to run it themselves/);
  });

  it("the Claude Code and Codex hook exits 2; Cursor's input shape is refused too", (t) => {
    const fixture = createCliContractFixture();
    t.after(() => fixture.cleanup());
    const command = "Set-MpPreference -DisableRealtimeMonitoring $true";
    const claude = fixture.run(
      ["gate-bash"],
      JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
    );
    assert.equal(claude.status, 2, claude.stdout + claude.stderr);
    assert.match(claude.stderr, /weakens a security control/);
    assert.doesNotMatch(claude.stderr, /Triage it first/);
    const cursor = fixture.run(["gate-bash"], JSON.stringify({ command }));
    assert.equal(cursor.status, 2, cursor.stdout + cursor.stderr);
    const query = fixture.run(
      ["gate-bash"],
      JSON.stringify({ tool_name: "Bash", tool_input: { command: "Get-MpComputerStatus" } }),
    );
    assert.equal(query.status, 0, query.stdout + query.stderr);
  });
});
