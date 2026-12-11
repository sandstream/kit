/**
 * kit-research O7: installing a remote-access or remote-management agent passed `gate-bash` with
 * exit 0 (`msiexec` of its MSI, `winget`/`choco`/`apt` of its package). It is refused now, for a
 * person to decide, and other installs pass as before. Windows commands are run here as strings on
 * Linux; nothing is installed.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  REMOTE_ACCESS_PRODUCTS,
  remoteAccessInstall,
  remoteAccessProduct,
} from "./install-gate-remote-access.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

const REFUSED: [command: string, product: string][] = [
  ["winget install AnyDeskSoftwareGmbH.AnyDesk", "AnyDesk"],
  ["winget install --id TeamViewer.TeamViewer -e --silent", "TeamViewer"],
  ["choco install anydesk -y", "AnyDesk"],
  ["choco install chrome-remote-desktop-host", "Chrome Remote Desktop"],
  ["scoop install rustdesk", "RustDesk"],
  ["brew install --cask teamviewer", "TeamViewer"],
  ["brew install rustdesk", "RustDesk"],
  ["sudo apt-get install -y rustdesk", "RustDesk"],
  ["apt install ./teamviewer_amd64.deb", "TeamViewer"],
  ["sudo dnf install -y teamviewer", "TeamViewer"],
  ["snap install rustdesk", "RustDesk"],
  ["flatpak install -y flathub com.rustdesk.RustDesk", "RustDesk"],
  ["msiexec /i AnyDesk.msi /qn", "AnyDesk"],
  ["msiexec /qn /i C:\\temp\\TeamViewer_Host.msi", "TeamViewer"],
  ["msiexec /i ScreenConnect.ClientSetup.msi /qn", "ScreenConnect (ConnectWise Control)"],
  ["msiexec /i ConnectWiseControl.ClientSetup.msi", "ScreenConnect (ConnectWise Control)"],
  ["msiexec /i UEMSAgent.msi /qn", "ManageEngine Endpoint Central agent"],
  ["msiexec /i AteraAgent.msi /qn", "Atera"],
  ["msiexec /i NinjaOneAgent-x86.msi /qn", "NinjaOne"],
  ["msiexec /i KcsSetup.msi", "Kaseya"],
  ["msiexec /i action1_agent(My_Org).msi /qn", "Action1"],
  ["msiexec /i meshagent64.msi", "MeshCentral"],
  ["msiexec /i tacticalagent-v2.msi", "TacticalRMM"],
  ["msiexec /i SimpleHelp-Remote-Access.msi", "SimpleHelp"],
  ["msiexec /i Splashtop_Streamer_Windows_DEPLOY.msi /qn", "Splashtop"],
  ["msiexec /i chromeremotedesktophost.msi /qn", "Chrome Remote Desktop"],
  ["msiexec /i rustdesk-1.3.0-x86_64.msi /qn", "RustDesk"],
  ["Start-Process msiexec -ArgumentList '/i AnyDesk.msi /qn' -Wait", "AnyDesk"],
  ["start msiexec /i AnyDesk.msi /qn", "AnyDesk"],
  ['cmd /c "msiexec /i AnyDesk.msi /qn"', "AnyDesk"],
  ['powershell -Command "winget install AnyDeskSoftwareGmbH.AnyDesk"', "AnyDesk"],
];

const ALLOWED = [
  "winget install Git.Git",
  "winget search anydesk",
  "winget uninstall AnyDeskSoftwareGmbH.AnyDesk",
  "choco install nodejs -y",
  "brew install ripgrep",
  "brew uninstall --cask teamviewer",
  "apt install ripgrep",
  "apt remove teamviewer",
  "msiexec /i C:\\build\\out\\kit.msi /qn",
  "msiexec /x AnyDesk.msi /qn",
  "msiexec /x {11111111-2222-3333-4444-555555555555} /qn",
  "echo winget install AnyDeskSoftwareGmbH.AnyDesk",
  "grep -r anydesk docs/",
  "npm install lateral-thinking",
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
  dir = mkdtempSync(join(tmpdir(), "kit-remote-access-gate-"));
  spawnSync("git", ["init", "-q", dir]);
  mkdirSync(join(dir, ".home"));
});
after(() => rmTemp(dir));

function gate(payload: unknown) {
  return spawnSync(process.execPath, [CLI, "gate-bash"], {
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

describe("remote-access agent gate, every harness (compiled CLI)", () => {
  for (const [command, product] of REFUSED) {
    it(`refuses: ${command}`, () => {
      for (const [harness, make] of Object.entries(HARNESSES)) {
        const r = gate(make(command, dir));
        assert.equal(r.status, 2, `${harness}: ${r.stderr}`);
        assert.ok(
          r.stderr.includes(`remote-access agent installed: ${product} (`),
          `${harness}: ${r.stderr}`,
        );
        assert.match(r.stderr, /gives someone remote control of this machine, so a person decides/);
      }
    });
  }
  // The allowed commands are checked against this gate only: a registry install may still be held
  // by the package triage, which needs the network.
  for (const command of ALLOWED) {
    it(`does not refuse as remote access: ${command}`, () => {
      assert.equal(remoteAccessInstall(command), null);
      for (const [harness, make] of Object.entries(HARNESSES)) {
        const r = gate(make(command, dir));
        assert.doesNotMatch(r.stderr, /remote-access agent/, harness);
      }
    });
  }
});

describe("remoteAccessProduct: the documented list", () => {
  it("names each product by a vendor installer name, and nothing else", () => {
    assert.equal(REMOTE_ACCESS_PRODUCTS.length, 14);
    assert.equal(remoteAccessProduct("C:\\a\\AnyDesk.msi"), "AnyDesk");
    assert.equal(remoteAccessProduct("com.rustdesk.RustDesk"), "RustDesk");
    assert.equal(remoteAccessProduct("atera"), "Atera");
    assert.equal(remoteAccessProduct("lateral"), null);
    assert.equal(remoteAccessProduct("iterate.msi"), null);
    assert.equal(remoteAccessProduct("kit.msi"), null);
  });
});
