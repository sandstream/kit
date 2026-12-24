/**
 * kit-research O7: installing a remote-access or remote-management agent passed `gate-bash` with
 * exit 0 (`msiexec` of its MSI, `winget`/`choco`/`apt` of its package). It is refused now, for a
 * person to decide, and other installs pass as before. Windows commands are run here as strings on
 * Linux; nothing is installed.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  REMOTE_ACCESS_PRODUCTS,
  remoteAccessInstall,
  remoteAccessProduct,
} from "./install-gate-remote-access.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** The entry the hooks run: the same answer as cli.js (gate-run.test.ts), at under half its CPU time. */
const GATE = join(dirname(fileURLToPath(import.meta.url)), "gate.js");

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

const GATE_ENV = (): NodeJS.ProcessEnv => ({
  ...process.env,
  HOME: join(dir, ".home"),
  USERPROFILE: join(dir, ".home"),
  KIT_NO_DOWNLOAD: "1",
  KIT_NO_UPDATE_CHECK: "1",
  KIT_AUDIT_ANCHOR: "0",
  KIT_HIDE_HOOK_SKIP_BANNER: "1",
});

type GateResult = { status: number | null; stderr: string };

/** One compiled `gate-bash` run, asynchronous so several can run at once. */
function gate(payload: unknown): Promise<GateResult> {
  return new Promise((resolveRun) => {
    const child = spawn(process.execPath, [GATE, "gate-bash"], { cwd: dir, env: GATE_ENV() });
    let stderr = "";
    child.stderr.setEncoding("utf-8").on("data", (chunk: string) => (stderr += chunk));
    child.stdout.resume();
    const timer = setTimeout(() => child.kill(), 60_000);
    child.on("close", (status) => {
      clearTimeout(timer);
      resolveRun({ status, stderr });
    });
    child.stdin.end(JSON.stringify(payload));
  });
}

/**
 * Every command under every harness: 184 runs of the compiled gate. Run one after another they took
 * ~70 s locally and passed the file's 180 s limit on loaded CI shards (kit#1545, kit#1547), so they
 * run a few at a time and the tests below read the results.
 */
const results = new Map<string, GateResult>();
const key = (command: string, harness: string) => `${harness}\u0000${command}`;

before(async () => {
  const jobs = [...REFUSED.map(([command]) => command), ...ALLOWED].flatMap((command) =>
    Object.entries(HARNESSES).map(([harness, make]) => ({ command, harness, make })),
  );
  const limit = Math.max(2, Math.min(8, availableParallelism()));
  let next = 0;
  const worker = async () => {
    while (next < jobs.length) {
      const job = jobs[next++];
      results.set(key(job.command, job.harness), await gate(job.make(job.command, dir)));
    }
  };
  await Promise.all(Array.from({ length: limit }, worker));
});

function resultOf(command: string, harness: string): GateResult {
  const r = results.get(key(command, harness));
  assert.ok(r, `no gate result for ${harness}: ${command}`);
  return r;
}

describe("remote-access agent gate, every harness (compiled gate)", () => {
  for (const [command, product] of REFUSED) {
    it(`refuses: ${command}`, () => {
      for (const harness of Object.keys(HARNESSES)) {
        const r = resultOf(command, harness);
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
      for (const harness of Object.keys(HARNESSES)) {
        assert.doesNotMatch(resultOf(command, harness).stderr, /remote-access agent/, harness);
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
