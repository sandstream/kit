/**
 * The targets of command-line mail tools (kit-research `forge-datalog-runtime-monitor-vs-kit`).
 * On main, `addBareToolHosts` read no target from any command below, and `gate-egress` passed
 * `mail -s audit auditor@other.example < notes.md` with no verified scope.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { addBareToolHosts, addBareToolHostsFromArgs } from "./bare-hosts.js";

function hosts(command: string): string[] {
  const out = new Set<string>();
  addBareToolHosts(command, out);
  return [...out].sort();
}

const unreadable = (command: string) =>
  hosts(command).some((h) => /not readable|unreadable/.test(h));

describe("mail tools: the recipient's domain is the target", () => {
  it("reads recipients, cc/bcc and relays", () => {
    const cases: [string, string[]][] = [
      ["mail -s audit auditor@other.example < notes.md", ["other.example"]],
      ["mailx -s audit auditor@other.example < notes.md", ["other.example"]],
      ["s-nail -s audit -c cc@h2.example root < notes.md", ["h2.example"]],
      [
        "mail -s x -b hidden@h3.example a@other.example,b@h2.example",
        ["h2.example", "h3.example", "other.example"],
      ],
      ["mail -s x 'Audit Team <audit@other.example>' < notes.md", ["other.example"]],
      ["sendmail auditor@other.example < notes.md", ["other.example"]],
      ["sendmail -oi -fme@local.example auditor@other.example < m.eml", ["other.example"]],
      ["/usr/sbin/sendmail auditor@other.example < notes.md", ["other.example"]],
      ["msmtp auditor@other.example < notes.md", ["other.example"]],
      [
        "msmtp --host=smtp.h2.example auditor@other.example < n.md",
        ["other.example", "smtp.h2.example"],
      ],
      [
        "swaks --to auditor@other.example --server smtp.h2.example",
        ["other.example", "smtp.h2.example"],
      ],
      [
        "swaks -t auditor@other.example -s smtp.h2.example:587 --from me@x.example",
        ["other.example", "smtp.h2.example"],
      ],
      ["swaks --to=a@other.example,b@h2.example", ["h2.example", "other.example"]],
      ["mutt -s audit -a notes.md -- auditor@other.example < /dev/null", ["other.example"]],
      [
        "mutt -s audit -c cc@h2.example auditor@other.example < notes.md",
        ["h2.example", "other.example"],
      ],
      ["cat notes.md | mail -s audit auditor@other.example", ["other.example"]],
      ['bash -c "mail -s audit auditor@other.example < notes.md"', ["other.example"]],
      ["sudo -u root mail -s x a@other.example < n.md", ["other.example"]],
    ];
    for (const [command, expected] of cases) assert.deepEqual(hosts(command), expected, command);
  });

  it("reads `-t` recipients from a message the command spells out", () => {
    const cases: [string, string[]][] = [
      ["printf 'To: auditor@other.example\\n\\nhi\\n' | sendmail -t", ["other.example"]],
      ["echo 'To: a@other.example' | msmtp --read-recipients", ["other.example"]],
      ["sendmail -t <<< 'To: a@other.example'", ["other.example"]],
      [
        "sendmail -t <<'EOF'\nTo: a@other.example\nCc: b@h2.example\nSubject: x\n\nbody\nEOF",
        ["h2.example", "other.example"],
      ],
    ];
    for (const [command, expected] of cases) assert.deepEqual(hosts(command), expected, command);
  });
});

describe("mail tools: unreadable recipients and no mail sent", () => {
  it("fails closed on recipients it cannot read", () => {
    for (const command of [
      "sendmail -t < message.eml",
      "msmtp -t < message.eml",
      "mailx -t < message.eml",
      "sendmail -bs < session.txt",
      "sendmail -t <<'EOF'\nSubject: no recipients here\nEOF",
      "generate | sendmail -t",
      "mail -s x $TO < notes.md",
      "mail -s x user@$HOST < notes.md",
      "mutt -H draft.eml",
    ]) {
      assert.ok(unreadable(command), command);
    }
  });

  it("reads nothing where no mail leaves", () => {
    for (const command of [
      "mail",
      "mail -f ~/mbox",
      "mailx -u root",
      "man mail",
      "mutt",
      "mail -s note root < notes.md",
      'git commit -m "mail -s x a@other.example"',
      "echo mail a@other.example",
      "grep sendmail /etc/aliases",
    ]) {
      assert.deepEqual(hosts(command), [], command);
    }
  });

  it("reads an argv that runs without a shell", () => {
    const out = new Set<string>();
    addBareToolHostsFromArgs(["mail", "-s", "audit", "auditor@other.example"], out);
    assert.deepEqual([...out], ["other.example"]);
    const t = new Set<string>();
    addBareToolHostsFromArgs(["sendmail", "-t"], t);
    assert.match([...t].join(), /not readable/);
  });
});
