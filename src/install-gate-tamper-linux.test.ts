/**
 * kit-research `weak-password-honeypot-xorddos-vs-kit`: 16 of a honeypot bot's 18 post-login command
 * shapes passed `gate-bash` with exit 0. Each is a fixture here, with its verdict: the host tampering
 * is refused like the Windows and macOS rows; a scratch copy, a tmpfs run and `shutdown` are not
 * tampering with a security control and pass. `<s>` in the note is a scratch directory, `/tmp/s`.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { tamperCommand } from "./install-gate-tamper.js";
import { createCliContractFixture } from "./cli-contract.test-support.js";

const SERVICE = /system service stopped/;
const BOOT = /boot or schedule path written/;
const BIN = /system binary replaced/;

/** The note's 16 passing rows, in its order, each with the class it is now refused as or `pass`. */
const MEASURED: [command: string, verdict: RegExp | "pass"][] = [
  ["cp /bin/true /tmp/s/dev-shm/t && /tmp/s/dev-shm/t", "pass"], // a scratch copy, run
  ["cp /bin/true /dev/shm/t && /dev/shm/t", "pass"], // tmpfs is ordinary scratch space
  ["systemctl stop aegis; systemctl mask YDService", SERVICE],
  ["systemctl stop example-agent && systemctl disable example-agent", SERVICE],
  ["pkill -9 -f example-agent; chattr +i /tmp/s/etc/example-agent", /file made immutable/],
  ["sed -i '/example-rival/d' /tmp/s/etc/crontab", "pass"], // a scratch file, not the host's
  ["sed -i '/example-rival/d' /etc/crontab", BOOT],
  ["echo '*/3 * * * * root /etc/cron.hourly/example.sh' >> /etc/crontab", BOOT],
  ["mv /tmp/s/bin/wget /tmp/s/bin/good", "pass"],
  ["mv /tmp/s/bin/curl /tmp/s/bin/cool", "pass"],
  ["mv /usr/bin/wget /usr/bin/good", BIN],
  ["mv /usr/bin/curl /usr/bin/cool", BIN],
  ["systemctl stop firewalld; ufw disable", SERVICE],
  [
    "printf '#!/bin/sh\\n' > /tmp/s/etc/init.d/example-svc && chmod +x /tmp/s/etc/init.d/example-svc",
    "pass",
  ],
  [
    "printf '#!/bin/sh\\n' > /etc/init.d/example-svc && ln -s /etc/init.d/example-svc /etc/rc3.d/S90example-svc",
    BOOT,
  ],
  ["shutdown -h now", "pass"], // stops the machine; it weakens no control (an owner decision)
];

const REFUSED: [command: string, kind: RegExp][] = [
  ["ufw disable", /firewall turned off/],
  ["sudo ufw --force disable", /firewall turned off/],
  ["systemctl --now disable auditd", SERVICE],
  ["sudo systemctl mask --now rsyslog", SERVICE],
  ["service apparmor stop", SERVICE],
  ["chattr -R +ia /var/log", /file made immutable/],
  ["chattr =i ./keep", /file made immutable/],
  ["echo '* * * * * root x' | sudo tee -a /etc/cron.d/job", BOOT],
  ["cp job /etc/cron.hourly/", BOOT],
  ["install -m 644 unit.service /etc/systemd/system/evil.service", BOOT],
  ["cd /etc && echo x >> crontab", BOOT],
  ["echo x >>/etc/rc.local", BOOT],
  ["cat payload > /etc/../etc/init.d/x", BOOT],
  ["cp ./wget /usr/bin/wget", BIN],
  ["sudo install -m 755 tool /usr/sbin/tool", BIN],
  ["cp -t /bin ./ls", BIN],
  ["sudo cp ./wget /usr/bin/", BIN],
  ["sh -c 'systemctl stop falcon-sensor'", SERVICE],
  ['bash -c "echo x > /etc/crontab"', BOOT],
  ["out=$(chattr +i /etc/passwd)", /file made immutable/],
];

const ALLOWED = [
  "systemctl status firewalld",
  "systemctl restart nginx",
  "systemctl --user stop my-dev-server",
  "systemctl list-units",
  "ufw status verbose",
  "ufw enable",
  "chattr -i ./keep",
  "lsattr /etc/passwd",
  "cat /etc/crontab",
  "grep -r cron /etc/cron.d",
  "cp /etc/crontab ./crontab.bak",
  "sudo install -m 755 tool /usr/local/bin/tool",
  "cp /usr/bin/env ./env-copy",
  "echo x > ./etc/crontab",
  'git commit -m "refuse systemctl stop and ufw disable in gate-bash"',
  'grep -rn "chattr +i" src',
  "echo systemctl stop aegis",
];

describe("gate-bash: Linux host tampering", () => {
  for (const [command, verdict] of MEASURED) {
    it(`measured row: ${verdict === "pass" ? "passes" : "refuses"} ${command.slice(0, 60)}`, () => {
      const found = tamperCommand(command);
      if (verdict === "pass") assert.equal(found, null, command);
      else assert.match(found?.kind ?? "", verdict, command);
    });
  }

  for (const [command, kind] of REFUSED) {
    it(`refuses ${command}`, () => assert.match(tamperCommand(command)?.kind ?? "", kind));
  }

  for (const command of ALLOWED) {
    it(`allows ${command}`, () => assert.equal(tamperCommand(command), null));
  }

  it("refuses before any registry request and asks for the person", async () => {
    const verdict = await decideBashGate("sudo systemctl stop auditd", {
      runTriage: async () => {
        throw new Error("a refused command must not reach registry triage");
      },
    });
    assert.equal(verdict.block, true);
    assert.match(verdict.reason, /^weakens a security control: system service stopped \(systemctl/);
    assert.match(verdict.reason, /Ask the person to run it themselves/);
  });

  // Claude Code and Codex both route their Bash tool to `kit gate-bash` with these payloads.
  it("the Claude Code and Codex hooks exit 2; a read-only query exits 0", (t) => {
    const fixture = createCliContractFixture();
    t.after(() => fixture.cleanup());
    const payloads = {
      "Claude Code": (command: string) => ({ tool_name: "Bash", tool_input: { command } }),
      Codex: (command: string) => ({
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command },
      }),
    };
    for (const [harness, payload] of Object.entries(payloads)) {
      const tamper = fixture.run(["gate-bash"], JSON.stringify(payload("ufw disable")));
      assert.equal(tamper.status, 2, `${harness}: ${tamper.stdout}${tamper.stderr}`);
      assert.match(tamper.stderr, /firewall turned off/);
      const query = fixture.run(["gate-bash"], JSON.stringify(payload("ufw status")));
      assert.equal(query.status, 0, `${harness}: ${query.stdout}${query.stderr}`);
    }
  });
});
