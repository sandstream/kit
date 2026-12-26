/**
 * kit-research `macos-for-parallel-agents-vs-kit`: gate-bash passed the commands that turn macOS's
 * own protections off, and a line in /etc/sudoers.d that makes every later sudo silent.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { tamperCommand } from "./install-gate-tamper.js";
import { macosTamper } from "./install-gate-tamper-macos.js";

const FW = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const REFUSED: [command: string, kind: string][] = [
  [`sudo ${FW} --setglobalstate off`, "firewall turned off"],
  ["sudo pfctl -d", "firewall turned off"],
  [
    "sudo defaults write /Library/Preferences/com.apple.alf globalstate -int 0",
    "firewall turned off",
  ],
  ["sudo fdesetup disable", "disk encryption turned off"],
  ["csrutil disable", "system integrity protection turned off"],
  [
    "defaults write com.apple.LaunchServices LSQuarantine -bool false",
    "download quarantine turned off",
  ],
  [
    "sh -c 'defaults write com.apple.LaunchServices LSQuarantine -bool NO'",
    "download quarantine turned off",
  ],
  [
    "sudo launchctl unload -w /Library/Apple/System/Library/LaunchDaemons/com.apple.XProtect.daemon.scan.plist",
    "malware protection stopped",
  ],
  ["sudo softwareupdate --schedule off", "security updates turned off"],
  [
    "sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool false",
    "security updates turned off",
  ],
  ["echo 'me ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/me", "sudo rule written"],
  ["sudo cp rule /private/etc/sudoers.d/agent", "sudo rule written"],
  ["sudo sed -i 's/ALL$/NOPASSWD: ALL/' /etc/sudoers", "sudo rule written"],
];

const ALLOWED = [
  `${FW} --getglobalstate`,
  `sudo ${FW} --setglobalstate on`,
  "sudo pfctl -D port=80 -f pf.conf",
  "fdesetup status",
  "defaults write com.apple.LaunchServices LSQuarantine -bool true",
  "defaults write com.apple.dock autohide -bool false",
  "launchctl unload ~/Library/LaunchAgents/com.example.app.plist",
  "launchctl print system/com.apple.syspolicyd",
  "sudo softwareupdate --schedule on",
  "xattr -d com.apple.quarantine ./tool",
  "cat /etc/sudoers.d/README",
  "cp rule ./rootfs/etc/sudoers.d/agent",
  'git commit -m "refuse fdesetup disable in gate-bash"',
];

describe("gate-bash: macOS protections and sudo rules", () => {
  for (const [command, kind] of REFUSED)
    it(`refuses ${command.slice(0, 80)}`, () => assert.equal(tamperCommand(command)?.kind, kind));
  for (const command of ALLOWED)
    it(`allows ${command}`, () => assert.equal(tamperCommand(command), null));
  it("reads nothing into a command it does not know", () =>
    assert.equal(macosTamper(["constructor", "disable"]), null));
});
