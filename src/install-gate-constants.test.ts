import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { withConstants } from "./install-gate-constants.js";
import { decideBashGate } from "./install-gate.js";
import type { GateDeps } from "./triage-gate.js";

const read = (command: string) => withConstants(command, {});
const gate = async (command: string) => {
  const passed = { passed: true, output: "TRIAGE PASSED" };
  const deps: GateDeps = {
    runTriage: async (type, target) => ({ type, target, ...passed }),
    recordPass: async () => {},
  };
  return (await decideBashGate(command, deps, process.cwd())).block;
};

describe("withConstants", () => {
  it("writes in a path the command sets once, at its start", () => {
    for (const [command, expected] of [
      ["S=/tmp/x; cp a $S/b", "S=/tmp/x; cp a /tmp/x/b"],
      ['export S=/tmp/x && cp a "${S}/b"', 'export S=/tmp/x && cp a "/tmp/x/b"'],
      ["S=/tmp/x\nW=$S/w\ncd $W", "S=/tmp/x\nW=$S/w\ncd /tmp/x/w"],
      ["S='/tmp/x'; cd $S # $S", "S='/tmp/x'; cd /tmp/x # $S"],
      ["S=/t; cat <<E > $S/a\n$S\nE\ncd $S", "S=/t; cat <<E > /t/a\n$S\nE\ncd /t"],
      [
        'S=/tmp/out; cp "$(ls -t a | head -1)" $S/x.png',
        'S=/tmp/out; cp "$(ls -t a | head -1)" /tmp/out/x.png',
      ],
      [
        `S=/tmp/out; cp "$(bash -c 'echo $S')" "$S/x.png"`,
        `S=/tmp/out; cp "$(bash -c 'echo $S')" "/tmp/out/x.png"`,
      ],
    ] as const)
      assert.equal(read(command), expected);
  });

  it("reads assignments after a cd or set -e only when they run for certain", () => {
    const rest = "S=/tmp/x; cp a $S/b";
    const folder = JSON.stringify(process.cwd()).slice(1, -1);
    const sure = ["cd nope; ", "set -e\n", "set -euo pipefail; cd ~/a\n"];
    if (process.platform !== "win32") sure.push(`cd ${folder} && `); // no `\\` or `C:` in a plain path
    for (const before of sure)
      assert.equal(read(before + rest), `${before}S=/tmp/x; cp a /tmp/x/b`);
    for (const before of ["cd nope && ", "cd /no/such/folder && ", "false && ", "cd $X; "])
      assert.equal(read(before + rest), before + rest, before);
  });

  it("leaves the text another shell reads", () => {
    for (const rest of [
      "bash -c 'rm -rf $S/*'",
      "bash <<'E'\nrm -rf $S/*\nE",
      "echo \\$S",
      `M="$(bash -c 'rm -rf $S/*')"`,
      "bash <<'E O'\nrm -rf $S/*\nE O",
      "cat <<E\n'\nE\nbash -c 'rm -rf $S/*'",
    ])
      assert.equal(read(`S=/tmp/x; ${rest}`), `S=/tmp/x; ${rest}`, rest);
  });

  it("leaves a variable whose value is not certain", () => {
    for (const command of [
      "S=/tmp/x\nS=~/.claude/skills\ncp a $S/b",
      "S=/tmp/x; read S; cp a $S/b",
      "S=/tmp/x; printf -v S %s /y; cp a $S/b",
      "S=/tmp/x; . ./env.sh; cp a $S/b",
      "S=/tmp/x; source env.sh; cp a $S/b",
      'S=/tmp/x; eval "$Q"; cp a $S/b',
      "S=/tmp/x cp a $S/b",
      "S=/tmp/x || cp a $S/b",
      "false && S=/tmp/x; cp a $S/b",
      "S=$(mktemp -d); cp a $S/b",
      "S=/tmp/*; cp a $S/b",
    ])
      assert.equal(read(command), command);
    const held = "S=/tmp/x; cp a $S/b";
    assert.equal(withConstants(held, { S: "/y" }), held, "the environment holds it");
  });

  it("does not follow a value that doubles", () => {
    const steps = Array.from({ length: 40 }, (_, i) => `V${i + 1}=$V${i}$V${i};`).join(" ");
    assert.ok(read(`V0=ab; ${steps} echo $V9 $V40`).length < 5000);
  });

  it("lets the gate read the path, and refuse where it leads", async () => {
    assert.equal(await gate("S=/tmp/x; cp a.txt $S/b.txt"), false);
    for (const command of [
      "S=~/.claude; cp -r new $S/skills/x",
      "S=/; rm -rf $S*",
      "S=--force; git push $S origin topic",
      "S=main; git push origin HEAD:$S",
    ])
      assert.equal(await gate(command), true, command);
  });
});
