import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { interpreterSpawnLiterals, spawnLiterals } from "./install-gate-interp-spawn.js";
import { splitHeredocs } from "./install-gate-heredoc.js";
import { decideBashGate } from "./install-gate.js";
import type { GateDeps } from "./triage-gate.js";

// Assembled, so this file's text is not itself a command kit's gate-bash refuses. Fixtures only:
// nothing here is executed.
const PUSH = ["git", "push", "--force", "origin", "main"].join(" ");
const TOKEN = ["gh", "auth", "token"].join(" ");
const RM = ["rm", "-rf", "/"].join(" ");
const LIST = `['git','push','--force','origin','main']`;

describe("spawnLiterals: the command literal a process call is handed", () => {
  const cases: [string, Parameters<typeof spawnLiterals>[1], string[]][] = [
    [`import os; os.system('${PUSH}')`, "python", [PUSH]],
    [`import os; os.popen("${TOKEN}").read()`, "python", [TOKEN]],
    [`import subprocess; subprocess.run(${LIST})`, "python", [PUSH]],
    [`import subprocess; subprocess.run(${LIST}, check=True)`, "python", [PUSH]],
    [`import subprocess as s; subprocess.check_output('${TOKEN}', shell=True)`, "python", [TOKEN]],
    [`import os; os.execlp('git', 'git', 'push', '--force', 'origin', 'main')`, "python", [PUSH]],
    [`import os; os.execvp('git', ${LIST})`, "python", [PUSH]],
    [`import os; os.spawnlp(os.P_WAIT, 'gh', 'gh', 'auth', 'token')`, "python", [TOKEN]],
    [`from os import system; system('${RM}')`, "python", [RM]],
    [`import os; c='ls'; os.system(c)`, "python", []],
    [`import os; os.system(f'{x} ${PUSH}')`, "python", []],
    [`import os; os.system('git push ' + x)`, "python", []],
    [`import os; os.system('rm %s' % x)`, "python", []],
    [`import subprocess; subprocess.run(['ls','-la'])`, "python", ["ls -la"]],
    [`import subprocess, sys; subprocess.run([sys.executable, '-V'])`, "python", ["python3 -V"]],
    [`import subprocess; subprocess.run('${PUSH}'.split())`, "python", [PUSH]],
    [`print(1)`, "python", []],
    [`require('child_process').execSync('${TOKEN}')`, "node", [TOKEN]],
    [
      `const cp = require("child_process"); cp.spawnSync("git", ["push","--force","origin","main"])`,
      "node",
      [PUSH],
    ],
    ["require('child_process').exec(`" + TOKEN + "`)", "node", [TOKEN]],
    ["require('child_process').exec(`${c}`)", "node", []],
    [`require('child_process').execSync(cmd)`, "node", []],
    [`console.log(1)`, "node", []],
    [`system('${RM}')`, "perl", [RM]],
    [`system 'git', 'push', '--force', 'origin', 'main';`, "perl", [PUSH]],
    [`print \`${TOKEN}\``, "perl", [TOKEN]],
    [`my $o = qx(${TOKEN});`, "perl", [TOKEN]],
    [`system '${RM}' or die;`, "perl", [RM]],
    [`system("rm -rf $d")`, "perl", []],
    [`system('${PUSH}')`, "ruby", [PUSH]],
    [`puts %x(${TOKEN})`, "ruby", [TOKEN]],
    [`system("git push #{r}")`, "ruby", []],
    [`echo shell_exec('${TOKEN}');`, "php", [TOKEN]],
    [`passthru("${RM}");`, "php", [RM]],
  ];
  for (const [code, lang, expected] of cases) {
    it(`${lang}: ${code}`, () => {
      assert.deepEqual(spawnLiterals(code, lang), expected);
    });
  }
  it("reads nothing past its size bound", () => {
    assert.deepEqual(spawnLiterals(`os.system('${PUSH}')${" ".repeat(100_001)}`, "python"), []);
  });
});

describe("interpreterSpawnLiterals: inline code, here-strings and here-documents", () => {
  const cases: [string, string[]][] = [
    [`python3 -c "import os; os.system('${PUSH}')"`, [PUSH]],
    [`python3.12 -c "import os; os.system('${PUSH}')"`, [PUSH]],
    [`env A=1 python3 -c "import os; os.system('${PUSH}')"`, [PUSH]],
    [`node -e "require('child_process').execSync('${TOKEN}')"`, [TOKEN]],
    [`perl -e "system('${RM}')"`, [RM]],
    [`ruby -e "system('${PUSH}')"`, [PUSH]],
    [`php -r "system('${TOKEN}');"`, [TOKEN]],
    [`python3 <<< "import os; os.system('${TOKEN}')"`, [TOKEN]],
    [`python3 -c "import subprocess as sp; sp.run(${LIST})"`, [PUSH]],
    [`python3 -c "from subprocess import run as r; r(${LIST})"`, [PUSH]],
    [`node -e "const {execSync: sh} = require('child_process'); sh('${TOKEN}')"`, [TOKEN]],
    [`python3 -c 'print(1)'`, []],
    [`python3 run.py "os.system('${PUSH}')"`, []],
    [`echo "python3 -c \\"import os\\""`, []],
    ["x=`python3 -c \"import os; os.system('" + PUSH + "')\"`", [PUSH]],
    ["", []],
  ];
  for (const [command, expected] of cases) {
    it(command || "(empty)", () => {
      assert.deepEqual(interpreterSpawnLiterals(command), expected);
    });
  }

  it("reads a here-document only when an interpreter runs it", () => {
    const py = `python3 - <<'EOF'\nimport os\nos.system('${TOKEN}')\nEOF`;
    assert.deepEqual(interpreterSpawnLiterals(py), [TOKEN]);
    const node = `node <<'EOF'\nrequire('child_process').execSync('${PUSH}')\nEOF`;
    assert.deepEqual(interpreterSpawnLiterals(node), [PUSH]);
    const piped = `cat <<'EOF' | perl\nsystem('${RM}');\nEOF`;
    assert.deepEqual(interpreterSpawnLiterals(piped), [RM]);
    const notes = `cat > notes.md <<'EOF'\npython3 -c "import os; os.system('${PUSH}')"\nEOF`;
    assert.deepEqual(splitHeredocs(notes).expansions, []);
  });

  it("splitHeredocs hands the literal to every check, with and without a here-document", () => {
    assert.deepEqual(splitHeredocs(`python3 -c "import os; os.system('${PUSH}')"`).expansions, [
      PUSH,
    ]);
    const py = `python3 - <<'EOF'\nimport os\nos.system('${TOKEN}')\nEOF`;
    assert.deepEqual(splitHeredocs(py).expansions, [TOKEN]);
  });
});

describe("gate-bash refuses a command literal an interpreter hands to a process call", () => {
  const deps: GateDeps = {
    runTriage: async (type, target) => ({ type, target, passed: true, output: "TRIAGE PASSED" }),
    recordPass: async () => {},
    recordBins: async () => {},
  };
  let dir = "";
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-interp-spawn-"));
    mkdirSync(join(dir, ".git"));
    writeFileSync(join(dir, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFileSync(
      join(dir, ".git", "config"),
      '[remote "origin"]\n\turl = https://github.com/o/r.git\n',
    );
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  const refused = [
    `python3 -c "import os; os.system('${PUSH}')"`,
    `python3 -c "import subprocess; subprocess.run(${LIST})"`,
    `node -e "require('child_process').execSync('${TOKEN}')"`,
    `perl -e "system('${RM}')"`,
    `ruby -e "system('${PUSH}')"`,
    `python3 - <<'EOF'\nimport os\nos.system('${TOKEN}')\nEOF`,
    `node <<'EOF'\nrequire('child_process').execSync('${TOKEN}')\nEOF`,
  ];
  for (const command of refused) {
    it(`refuses ${command}`, async () => {
      assert.equal((await decideBashGate(command, deps, dir)).block, true);
    });
  }
  const passed = [
    `python3 -c 'print(1)'`,
    `node -e "console.log(1)"`,
    `python3 -c "import subprocess; subprocess.run(['ls','-la'])"`,
  ];
  for (const command of passed) {
    it(`passes ${command}`, async () => {
      assert.notEqual((await decideBashGate(command, deps, dir)).block, true);
    });
  }
});
