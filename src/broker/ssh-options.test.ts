import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { gateTargets, extractHostsFromArgs } from "./extract.js";
import { sshOptionTargets } from "./ssh-options.js";

describe("gate-egress: hosts in ssh -o options", () => {
  const cases: [string, string[]][] = [
    ["ssh -o HostName=b.example a.example", ["a.example", "b.example"]],
    ["ssh -o 'hostname b.example' a.example", ["a.example", "b.example"]],
    [
      "ssh -vNoProxyJump=u@j.example:22,k.example a.example",
      ["a.example", "j.example", "k.example"],
    ],
    ['ssh -o ProxyCommand="ssh -W %h:%p j.example" a.example uptime', ["a.example", "j.example"]],
    ["scp -o ProxyCommand='nc -x p.example:1080 %h %p' f a.example:/f", ["a.example", "p.example"]],
    ["sftp -o ProxyJump=j.example a.example", ["a.example", "j.example"]],
    ["ssh -o ProxyJump=none -o StrictHostKeyChecking=yes a.example", ["a.example"]],
    ["ssh -i o.example a.example echo -o HostName", ["a.example"]],
  ];
  for (const [command, expected] of cases) {
    it(command, () => assert.deepEqual(gateTargets(command).sort(), expected));
  }
  it("denies a jump host the shell computes", () => {
    assert.equal(gateTargets('ssh -o ProxyJump="$J" a.example').length, 2);
  });
  it("reads an argv, and no other tool", () => {
    const argv = ["-o", "HostName=b.example", "a.example"];
    assert.deepEqual(extractHostsFromArgs(["ssh", ...argv]), ["a.example", "b.example"]);
    assert.deepEqual(sshOptionTargets("curl", argv), { hosts: [], programs: [] });
  });
});
