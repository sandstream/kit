import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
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

const deps: GateDeps = {
  runTriage: async (type, target) => ({ type, target, passed: target !== "evil", output: "" }),
  recordPass: async () => {},
  recordBins: async () => {},
};

let dir = "";
const put = (name: string, text: string | Buffer) => {
  writeFileSync(join(dir, name), text);
  chmodSync(join(dir, name), 0o755);
};

before(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-script-files-")));
  mkdirSync(join(dir, ".git"));
  writeFileSync(join(dir, ".git", "HEAD"), "ref: refs/heads/topic\n");
  writeFileSync(join(dir, ".git", "config"), '[remote "origin"]\n\turl = https://github.com/o/r\n');
  for (const d of ["sub", "lib", "t"]) mkdirSync(join(dir, d));
  put("bad.sh", `${BASH}set -e\necho start\n${PUSH}\necho done\n`);
  put("ok.sh", `${BASH}# never run: ${PUSH}\nset -euo pipefail\nnpm test\necho "done"\n`);
  put("bad", `${BASH}${PUSH}\n`);
  put("noline", `${PUSH}\n`);
  put("tool.py", `#!/usr/bin/env python3\n# ${PUSH}\nprint(1)\n`);
  put("binary", Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 0, 1]));
  put("sub/inner.sh", `${BASH}${PUSH}\n`);
  put("calls.sh", `${BASH}cd "$(dirname "$0")"\n./sub/inner.sh\n`);
  put(
    "self-dir.sh",
    `${BASH}D="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"\n. "$D/lib/bad.sh"\nf\n`,
  );
  put("lib/bad.sh", `f() {\n  ${PUSH}\n}\n`);
  put("var.sh", `${BASH}F=--force\ngit push $F origin main\n`);
  put("data.sh", `${BASH}cat <<'EOF'\n${PUSH}\nEOF\n`);
  put("loop.sh", `${BASH}. ./loop.sh\n`);
  put("evil.sh", `${BASH}npm test\nnpm install evil\n`);
  put("trail.sh", `${BASH}rm .kit-audit.jsonl\n`);
  put("big.sh", `# ${"x".repeat(MAX_SCRIPT_BYTES - 2)}\n`);
  for (let i = 0; i < 6; i++) put(`deep${i}.sh`, `${BASH}bash deep${i + 1}.sh\n`);
  put("deep6.sh", `${BASH}echo end\n`);
  put("case.sh", `${BASH}case "$1" in\n  sub/*|./bad.sh) echo hi ;;\n  *) ./ok.sh ;;\nesac\n`);
  put(
    "sub/up.sh",
    `${BASH}ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"\nbash "$ROOT/bad.sh"\n`,
  );
  put("array.sh", `${BASH}FILES=(\n  ./bad\n  sub/inner.sh\n)\nA=(./bad.sh ./bad)\necho ok\n`);
  writeFileSync(join(dir, "notes"), `${PUSH}\n`);
  chmodSync(join(dir, "notes"), 0o644);
  const copies = `${BASH}set -e\ncp "$1" "$2"\n`;
  put("copies.sh", `${copies}cp "$2" "$3"\nmv "$3" "$4"\n`);
  put("copies-then-push.sh", `${copies}${PUSH}\n`);
  put("writes.sh", `${BASH}sed -i s/a/b/ gen.sh\nbash gen.sh\n`);
  put("big-push.sh", `${PUSH}\n${"echo a\n".repeat(MAX_SCRIPT_BYTES / 7)}`);
  put("cds.sh", "cd a;".repeat(600));
  put("grown.sh", `V=${"x".repeat(900)}\necho ${"$V ".repeat(200)}\n`);
  const counted = Array.from({ length: 90 }, (_, i) => `a=$(echo ${i})`).join("\n");
  put("many.sh", `${counted}\nb=$(npm i evil)\n`);
  put("t/b.sh", `${PUSH}\n`);
});
after(() => rmTemp(dir));

const decide = (command: string) => decideBashGate(command, deps, dir);

describe("gate-bash reads a script file and refuses what it would refuse typed out", () => {
  const refused: string[] = [
    "./bad --flag",
    "./noline",
    "cat ok.sh bad.sh | sh",
    "if true; then ./bad.sh; fi",
    'bash -c "cd sub && ./inner.sh"',
    "eval './bad.sh'",
    "x=$(./bad.sh)",
    "trap ./bad.sh EXIT",
    "BASH_ENV=./bad.sh bash -c ls",
    "find . -maxdepth 0 -exec bash bad.sh \\;",
    "for f in t/*.sh; do bash $f; done",
    "bash calls.sh",
    "bash self-dir.sh",
    "bash var.sh",
    `cat > new.sh <<'EOF'\n${PUSH}\nEOF\nbash new.sh`,
    `cat > new <<'EOF'\n${PUSH}\nEOF\nchmod +x new && ./new`,
  ];
  for (const command of refused) {
    it(`refuses ${command}`, async () => {
      const verdict = await decide(command);
      assert.equal(verdict.block, true);
      assert.equal(verdict.block && verdict.refusal, "force push", verdict.reason);
    });
  }

  it("names the script and the line", async () => {
    assert.match((await decide("bash bad.sh")).reason, /^bad\.sh, line 4: /);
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

const posix = {
  skip: process.platform === "win32" && "file modes, FIFOs and unprivileged symlinks are POSIX",
};

/** The one notice of an allowed command, or why it was refused. */
const notice = async (command: string) => {
  const verdict = await decide(command);
  return verdict.block ? `refused: ${verdict.reason}` : (verdict.notice ?? "");
};

describe("gate-bash warns once of what it cannot read in a script, and passes", () => {
  const cases: [string, RegExp][] = [
    ["bash big.sh", /big\.sh is larger than 64 KiB/],
    ["bash /dev/stdin", /not a regular file|cannot be opened|does not exist/],
    ["bash absent.sh", /absent\.sh does not exist yet/],
    ["ls *.sh | xargs -n1 bash", /path kit cannot tell/],
    ["git checkout topic && bash ok.sh", /changed by `git checkout`/],
    ["bash deep0.sh", /nested more than/],
    ["bash copies.sh a", /: copies\.sh, line 3: skill install: .*\(and 2 more in copies\.sh\)/],
    ["source lib/bad.sh", /line 2: a function that nothing kit read calls cannot be undone: force/],
    ["bash cds.sh", /changes directory more than/],
    ["bash grown.sh", /over 100000 characters/],
  ];
  for (const [command, why] of cases)
    it(command, async () => {
      const said = await notice(command);
      assert.match(said, /^kit did not refuse this command/);
      assert.match(said, why);
    });

  it("follows a symlink, and never waits on a FIFO", posix, async () => {
    assert.equal(spawnSync("mkfifo", [join(dir, "pipe.sh")]).status, 0);
    symlinkSync(join(dir, "bad.sh"), join(dir, "link.sh"));
    symlinkSync("/dev/zero", join(dir, "zero.sh"));
    assert.match((await decide("bash link.sh")).reason, /link\.sh, line 4/);
    for (const name of ["pipe.sh", "zero.sh"])
      assert.match(await notice(`./${name}`), /not a regular file/);
  });
});

describe("a dangerous action is refused whatever kit cannot read around it", () => {
  const push: [string, RegExp][] = [
    ["bash copies-then-push.sh", /line 4: /], // after a copy kit cannot resolve
    ["bash big-push.sh", /line 1: /], // in the part of a long script that is read
    ["chmod +x notes && ./notes", /line 1: /],
    [`echo '${PUSH}' > ok.sh; bash ok.sh`, /ok\.sh, line 1: /],
    [`printf '#!/bin/sh\n' > n.sh; echo "${PUSH}" >> n.sh; sh n.sh`, /n\.sh, line 2: /],
  ];
  for (const [command, where] of push)
    it(command, async () => {
      const verdict = await decide(command);
      assert.equal(verdict.block && verdict.refusal, "force push", verdict.reason);
      assert.match(verdict.reason, where);
    });

  it("reads past any number of nested commands", async () => {
    assert.match((await decide("bash many.sh")).reason, /^many\.sh, line 91: /);
  });

  it("refuses a script the typed command writes first, and warns of it inside a script", async () => {
    for (const write of ["sed -i s/a/b/ ok.sh", "cp t/b.sh ok.sh", 'echo "$X" > ok.sh']) {
      const verdict = await decide(`${write}; bash ok.sh`);
      assert.equal(verdict.block && verdict.refusal, "script the command writes first", write);
    }
    assert.match(await notice("bash writes.sh"), /changed by `sed` before it runs/);
  });
});

describe("what gate-bash still passes", () => {
  const passed = [
    "./ok.sh && npm test",
    "./binary --help",
    "python3 -m venv .venv && source .venv/bin/activate && pytest",
    "tar xzf t.tgz && chmod +x tool && ./tool",
    "bash data.sh",
    "bash loop.sh",
    "bash case.sh",
    "bash array.sh",
    "rm -rf ./absent/dir",
    "cat > new.sh <<'EOF'\necho hi\nEOF\nbash new.sh",
    'T=$(mktemp -d); echo x > "$T/a"; bash ok.sh',
    "source <(kubectl completion bash)",
  ];
  for (const command of passed) {
    it(`passes ${command}`, async () => {
      const verdict = await decide(command);
      assert.equal(verdict.block, false, verdict.reason);
    });
  }

  it("says nothing of a missing file the text tests for", async () => {
    assert.equal(await notice("[ -f absent.sh ] && . ./absent.sh"), "");
  });

  it("reads no file without a directory to read it from", async () => {
    assert.equal((await decideBashGate("bash bad.sh", deps)).block, false);
    assert.deepEqual(commandScripts("", dir), []);
  });
});
