import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decideBashGate } from "./install-gate.js";
import { MAX_SCRIPT_BYTES } from "./install-gate-script-read.js";
import { commandScripts } from "./install-gate-script-files.js";
import { selfProtectCommandRefusal } from "./gate-self-protect.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { GateDeps } from "./triage-gate.js";

// Fixtures only: nothing here is executed. Assembled, so this file is not itself a refused command.
const PUSH = ["git", "push", "--force", "origin", "main"].join(" ");
const BASH = "#!/usr/bin/env bash\n";
const WINDOWS = process.platform === "win32" && "FIFOs and /dev/zero are POSIX";

const deps: GateDeps = {
  runTriage: async (type, target) => ({ type, target, passed: target !== "evil", output: "" }),
  recordPass: async () => {},
  recordBins: async () => {},
};

let dir = "";
const put = (name: string, text: string | Buffer) => {
  fs.writeFileSync(join(dir, name), text);
  fs.chmodSync(join(dir, name), 0o755);
};

before(() => {
  dir = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "kit-script-files-")));
  for (const d of [".git", "sub", "lib", "t"]) fs.mkdirSync(join(dir, d));
  put(".git/HEAD", "ref: refs/heads/topic\n");
  put(".git/config", '[remote "origin"]\n\turl = https://github.com/o/r\n');
  put("bad.sh", `${BASH}set -e\necho start\n${PUSH}\necho done\n`);
  put("ok.sh", `${BASH}# never run: ${PUSH}\nset -euo pipefail\nnpm test\necho "done"\n`);
  for (const name of ["bad", "sub/inner.sh"]) put(name, `${BASH}${PUSH}\n`);
  put("calls.sh", `${BASH}cd "$(dirname "$0")"\n./sub/inner.sh\n`);
  put("lib/bad.sh", `f() {\n  ${PUSH}\n}\n`);
  put("evil.sh", `${BASH}npm test\nnpm install evil\n`);
  put("big.sh", `# ${"x".repeat(MAX_SCRIPT_BYTES - 2)}\n`);
  put("array.sh", `${BASH}FILES=(\n  ./bad\n  sub/inner.sh\n)\nA=(./bad.sh ./bad)\necho ok\n`);
  for (const name of ["notes", "t/b.sh"]) put(name, `${PUSH}\n`);
  fs.chmodSync(join(dir, "notes"), 0o644);
  const copies = `${BASH}set -e\ncp "$1" "$2"\n`;
  put("copies.sh", `${copies}cp "$2" "$3"\nmv "$3" "$4"\n`);
  put("copies-then-push.sh", `${copies}${PUSH}\n`);
  const deep = `echo a\n${"sudo ".repeat(12)}ls\n`;
  put("deep.sh", deep);
  put("deep-push.sh", `${deep}${PUSH}\n`);
  put("writes.sh", `${BASH}sed -i s/a/b/ gen.sh\nbash gen.sh\n`);
  put("big-push.sh", `${PUSH}\n${"echo a\n".repeat(MAX_SCRIPT_BYTES / 7)}`);
  put("grown.sh", `V=${"x".repeat(900)}\necho ${"$V ".repeat(200)}\n`);
  const counted = Array.from({ length: 90 }, (_, i) => `a=$(echo ${i})`).join("\n");
  put("many.sh", `${counted}\nb=$(npm i evil)\n`);
  const last = {
    "long.sh": PUSH,
    "trail.sh": "rm .kit-audit.jsonl",
    "calls2.sh": "echo ./bad | sh",
  };
  for (const [name, line] of Object.entries(last))
    put(name, `V=a\nV=b\nV=c\n${"echo $V\n".repeat(4000)}${line}\n`);
});
after(() => rmTemp(dir));

const decide = (command: string) => decideBashGate(command, deps, dir);

describe("gate-bash reads a script file and refuses what it would refuse typed out", () => {
  it("names the script and the line", async () => {
    assert.match((await decide("bash bad.sh")).reason, /^bad\.sh, line 4: /);
    assert.match((await decide("bash many.sh")).reason, /^many\.sh, line 91: /);
    assert.match((await decide("bash calls.sh")).reason, /^\.\/sub\/inner\.sh, line 2: /);
    const evil = await decide("bash evil.sh");
    assert.match(evil.reason, /^evil\.sh, line 3: /);
    assert.equal(evil.block && evil.refusal, "untriaged code");
  });
  it("reads kit's own trail and wiring in a script too", () => {
    const found = selfProtectCommandRefusal("bash trail.sh", dir, dir);
    assert.equal(found?.refusal, "changes kit's trail");
    assert.match(found?.reason ?? "", /^trail\.sh: /);
  });
});

/** The one notice of an allowed command, or why it was refused. */
const notice = async (command: string) => {
  const verdict = await decide(command);
  return verdict.block ? `refused: ${verdict.reason}` : (verdict.notice ?? "");
};

describe("gate-bash warns once of what it cannot read in a script, and passes", () => {
  const cases: [string, RegExp][] = [
    ["bash big.sh", /big\.sh is larger than 64 KiB/],
    ["git checkout topic && bash ok.sh", /changed by `git checkout`/],
    ["bash copies.sh a", /: copies\.sh, line 3: skill install: .*\(and 2 more in copies\.sh\)/],
    ["source lib/bad.sh", /line 2: a function that nothing kit read calls cannot be undone: force/],
    ["bash deep.sh", /deep\.sh, line 2: UNREADABLE COMMAND/],
    ["bash grown.sh", /over 100000 characters/],
  ];
  for (const [command, why] of cases)
    it(command, async () => {
      const said = await notice(command);
      assert.match(said, /^kit did not refuse this command/);
      assert.match(said, why);
    });

  it("follows a symlink, and never waits on a FIFO", { skip: WINDOWS }, async () => {
    assert.equal(spawnSync("mkfifo", [join(dir, "pipe.sh")]).status, 0);
    fs.symlinkSync(join(dir, "bad.sh"), join(dir, "link.sh"));
    fs.symlinkSync("/dev/zero", join(dir, "zero.sh"));
    assert.match((await decide("bash link.sh")).reason, /link\.sh, line 4/);
    for (const name of ["pipe.sh", "zero.sh"])
      assert.match(await notice(`./${name}`), /not a regular file/);
  });
});

describe("a dangerous action is refused whatever kit cannot read around it", () => {
  const push: [string, RegExp][] = [
    ["bash copies-then-push.sh", /line 4: /], // after a copy kit cannot resolve
    ["bash deep-push.sh", /line 3: /], // after a line that nests past what kit reads
    ["bash long.sh", /line 4004: /], // where variables make more text than kit reads
    ["bash calls2.sh", /^\.\/bad, line 2: /],
    ["bash big-push.sh", /line 1: /], // in the part of a long script that is read
    ["chmod +x notes && ./notes", /line 1: /],
    ['bash -c "cd sub && ./inner.sh"', /line 2: /],
    [`cat > new <<'EOF'\n${PUSH}\nEOF\nchmod +x new && ./new`, /line 1: /],
    [`echo '${PUSH}' > ok.sh; bash ok.sh`, /ok\.sh, line 1: /],
    [`printf '#!/bin/sh\n' > n.sh; echo "${PUSH}" >> n.sh; sh n.sh`, /n\.sh, line 2: /],
  ];
  for (const [command, where] of push)
    it(command, async () => {
      const verdict = await decide(command);
      assert.equal(verdict.block && verdict.refusal, "force push", verdict.reason);
      assert.match(verdict.reason, where);
    });
  it("refuses a script the typed command writes first, and warns of it inside a script", async () => {
    for (const write of ["sed -i s/a/b/ ok.sh", "cp t/b.sh ok.sh", 'echo "$X" > ok.sh']) {
      const verdict = await decide(`${write}; bash ok.sh`);
      assert.equal(verdict.block && verdict.refusal, "script the command writes first", write);
    }
    assert.match(await notice("bash writes.sh"), /changed by `sed` before it runs/);
  });
});

it("still passes a harmless script, and reads none without a directory", async () => {
  for (const command of ["bash array.sh", "cat > n2.sh <<'EOF'\necho hi\nEOF\nbash n2.sh"])
    assert.equal((await decide(command)).block, false, command);
  assert.equal((await decideBashGate("bash bad.sh", deps)).block, false);
  assert.deepEqual(commandScripts("[ -f absent.sh ] && . ./absent.sh", dir), []);
});

describe("a here-document written to a path in a variable is the text that runs", () => {
  const write = (file: string, body: string) => `cat > $S/${file} <<'E'\n${body}\nE\n`;
  const passes = [
    `S=/tmp/x\n${write("a.sh", "echo a")}${write("b", "echo b")}bash $S/a.sh && bash $S/b`,
    `for S in /tmp/x /tmp/y; do\n${write("a", "echo a")}bash $S/a\ndone`,
  ];
  const refused = [
    `S=/tmp/x\n${write("a", "echo a")}${write("b", PUSH)}bash $S/b`,
    `S=/tmp/x\n${write("a", "echo a")}${write("b", PUSH)}X="bash $S/b"; $X`,
    // The script runs before a second here-document replaces it.
    `S=/tmp/x\nX='bash /tmp/x/a'\n${write("a", PUSH)}$X\n${write("a", "echo a")}`,
  ];
  for (const command of passes)
    it(command, async () => {
      const verdict = await decide(command);
      assert.equal(verdict.block, false, verdict.reason);
    });
  for (const command of refused)
    it(command, async () => {
      const verdict = await decide(command);
      assert.equal(verdict.block && verdict.refusal, "force push", verdict.reason);
    });
  it("stays unknown when something else writes the file too", async () => {
    const verdict = await decide(`S=/tmp/x\n${write("a", "echo a")}sed -i s/a/b/ $S/a; bash $S/a`);
    assert.equal(verdict.block && verdict.refusal, "script the command writes first");
  });
});

describe("a notice is left only for what kit did not read", () => {
  const away = "/opt/kit-none/activate";
  const long = 'echo "some text"\n'.repeat(3_000);
  const cases: [name: string, script: string, says: RegExp][] = [
    [
      "a value of several",
      `for c in ls "${PUSH}"; do $c; done\n${long}`,
      /line 1: cannot be undone/,
    ],
    ["the last of many values", `F=-v\nF=--force\n${long}git push $F origin main`, /cannot be un/],
    ["a target with known values", "f=a\nf=b\ncp -r x $f", /^$/],
    ["a target with one unknown value", "f=a\nf=$1\ncp -r x $f", /skills folder/],
    ["a file renamed beside itself", 'mv "$1.new" "$1"; cp "$1" "$1.bak"', /^$/],
    ["a name that ends in a variable", "cp -r x x$V", /skills folder/],
    ["a script beside this one", 'D=$(cd "$(dirname "$0")" && pwd)\n. "$D/ok.sh"', /^$/],
    ["a script kit cannot place", 'D=$(foo)\n. "$D/ok.sh"', /path kit cannot tell/],
    ["an absent file, first", `source ${away}\nconda activate x\nsource ${away}`, /^$/],
    ["an absent file, after a program", `make\nsource ${away}`, /does not exist yet/],
    ["an absent file in a loop", `for i in 1 2; do . ${away}; make; done`, /does not exist yet/],
    ["an absent file in the project", "source ./absent", /does not exist yet/],
    ["a variable read again", "F=-v\nread F\ngit push $F origin main", /cannot be un|kit cannot/],
  ];
  for (const [name, script, says] of cases)
    it(name, async () => {
      put("now.sh", `${script}\n`);
      assert.match(await notice("bash now.sh"), says);
    });
});
