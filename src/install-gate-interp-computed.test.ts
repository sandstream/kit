import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { computedSpawnRefusal, computedSpawn } from "./install-gate-interp-computed.js";
import { decideBashGate, shellRunTexts } from "./install-gate.js";
import type { GateDeps } from "./triage-gate.js";

// Fixtures only: nothing here is executed.
type Lang = Parameters<typeof computedSpawn>[1];

describe("computedSpawn: a process call whose command is not a literal", () => {
  const computed: [string, Lang][] = [
    [`import os,sys; os.system(sys.argv[1])`, "python"],
    [`import os; c='ls'; os.system(c)`, "python"],
    [`import os; os.system(f'ls {x}')`, "python"],
    [`import os; os.system('ls ' + x)`, "python"],
    [`import os; os.system('ls %s' % x)`, "python"],
    [`import os; print(f"{os.popen(c).read()}")`, "python"],
    [`import subprocess; subprocess.run(cmd, shell=True)`, "python"],
    [`import subprocess; subprocess.run(args=cmd)`, "python"],
    [`import subprocess; subprocess.run(['git', 'push', x])`, "python"],
    [`import subprocess; subprocess.run(*a)`, "python"],
    [`import os; os.execvp('git', args)`, "python"],
    [`import os; os.execlp('git', 'git', 'push', x)`, "python"],
    [`import os; os.spawnvp(os.P_WAIT, 'git', args)`, "python"],
    [`require('child_process').execSync(cmd)`, "node"],
    [`const cp = require('node:child_process'); cp.exec(cmd)`, "node"],
    ["const { exec } = require('child_process'); exec(`git push ${f}`)", "node"],
    [`import cp from 'child_process'; cp.spawnSync('git', args)`, "node"],
    [`require('child_process').execFileSync('git', ['push', x])`, "node"],
    [`Bun.spawn(cmd)`, "node"],
    [`system($ARGV[0])`, "perl"],
    [`system "rm -rf $d";`, "perl"],
    [`my $o = \`git push $f\`;`, "perl"],
    [`exec @ARGV`, "perl"],
    [`system(ARGV[0])`, "ruby"],
    [`c = ARGV[0]; system c`, "ruby"],
    [`puts \`git push #{f}\``, "ruby"],
    [`require 'open3'; o, s = Open3.capture2(cmd)`, "ruby"],
    // Not told apart from a call: a reader that skips text can be made to skip a call.
    [`print("os.system(cmd) starts a shell")`, "python"],
    [`x = 1  # os.system(cmd)`, "python"],
    [`console.log("child_process execSync(cmd)")`, "node"],
    [`x=/[/*]/;require('child_process').execSync(c)`, "node"],
    [`x=/[/*]/;require('child_process').execSync(c);y=/[*/]/`, "node"],
    [`x=/[//]/;require('child_process').execSync(c)`, "node"],
    ["x=`http://a`;require('child_process').execSync(c)", "node"],
    [`x=/"/;require('child_process').execSync(c);y=/"/`, "node"],
    [`import os; x=f"{d["a"]}#{os.system(c)}"`, "python"],
    [`import os; x=t"{os.system(c)}"`, "python"],
    [`import os; x='a\\\n"';os.system(c);y='"'`, "python"],
    [`from os import *; system(c)`, "python"],
    [`1/system($x)`, "perl"],
    [`PI/system($x)`, "perl"],
    [`"a".system($x)`, "perl"],
    [`1|system($x)`, "perl"],
    [`1^system($x)`, "perl"],
    [`\\system($x)`, "perl"],
    [`CORE::system($x)`, "perl"],
    [`exit system $x`, "perl"],
    [`print "a" . lc system $x`, "perl"],
    [`$x =~ /a/; system $c`, "perl"],
    [`print "a", \`$x\``, "perl"],
    [`Kernel.system(c)`, "ruby"],
    [`Process::spawn(c)`, "ruby"],
    [`exit system c`, "ruby"],
    [`echo shell_exec($argv[1]);`, "php"],
    [`exec($c, $out);`, "php"],
  ];
  for (const [code, lang] of computed) {
    it(`${lang}: ${code}`, () => assert.notEqual(computedSpawn(code, lang), null));
  }

  const read: [string, Lang][] = [
    [`import os; os.system('ls -la')`, "python"],
    [`import subprocess; subprocess.run(['ls'], check=True, cwd=d, env=e)`, "python"],
    [`import subprocess; subprocess.run(args=['ls'], cwd=d)`, "python"],
    [`import subprocess, sys; subprocess.run([sys.executable, '-m', 'pytest'])`, "python"],
    [`import subprocess; subprocess.check_output('git log -1'.split())`, "python"],
    [`import os; os.execvpe('ls', ['ls'], env)`, "python"],
    [`import os; os.execle('/bin/ls', 'ls', env)`, "python"],
    [`import platform; print(platform.system())`, "python"],
    [`print("the operating system (Linux)")`, "python"],
    [`def system(self, x): pass`, "python"],
    [`import re; s = re.sub(r'a', 'b', s); print(s)`, "python"],
    [`const m = /v(.+)/.exec(line)`, "node"],
    [`const cp = require('child_process'); const m = re.exec(cp.execSync('git tag'))`, "node"],
    [`db.exec(sql)`, "node"],
    [`require('child_process').execSync('git tag', opts)`, "node"],
    [`require('child_process').exec('git tag', (e, o) => console.log(o))`, "node"],
    [`require('child_process').spawnSync('ls', { cwd: d })`, "node"],
    [`require('child_process').execFileSync(process.execPath, ['-v'])`, "node"],
    [`print if /system($|\\s)/`, "perl"],
    [`s/system $a/exec $b/g`, "perl"],
    ["s/`([^`$]+)`/<$1>/g", "perl"],
    [`print "the system $x"`, "perl"],
    [`print if /^system(a|$b)/`, "perl"],
    [`s/system($a)/x/`, "perl"],
    [`system('ls') == 0 or die $!`, "perl"],
    [`system 'ls' and die "x $?"`, "perl"],
    [`system('ls', chdir: d, exception: true)`, "ruby"],
    [`puts $stdin.read.gsub(/exec (.+)/, x)`, "ruby"],
    [`db.exec(sql)`, "ruby"],
    [`$r = curl_exec($ch); $pdo->exec($sql);`, "php"],
    [`exec('ls', $out, $code);`, "php"],
  ];
  for (const [code, lang] of read) {
    it(`passes ${lang}: ${code}`, () => assert.equal(computedSpawn(code, lang), null));
  }
});

describe("computedSpawn: no bound passes silently", () => {
  it("refuses what is too long to read, in length or in arguments", () => {
    assert.match(
      computedSpawn(`os.system(c)${" ".repeat(100_001)}`, "python") ?? "",
      /over 100000/,
    );
    const many = `import os; os.execlp('ls', ${"'a', ".repeat(40)}x)`;
    assert.equal(computedSpawn(many, "python"), "os.execlp");
  });
  it("finds a call behind any amount of blank space", () => {
    const blank = " ".repeat(300);
    assert.ok(computedSpawn(`require('child_process')${blank}.exec(c)`, "node"));
    assert.ok(computedSpawn(`my $x =${blank}system $c;`, "perl"));
  });
});

describe("text built to be slow costs little CPU time", () => {
  // The hook has a time limit, and a harness may let the command through when it runs past it.
  const fill = (unit: string) => unit.repeat(Math.floor(98_000 / unit.length));
  const shapes: [string, string][] = [
    ["a method call per 10 characters", `node -e 'require("child_process");${fill("x.exec(1);")}'`],
    ["an import per 16 characters", `python3 -c '${fill("import os as o;")}'`],
    ["a literal call per 17 characters", `python3 -c '${fill(`os.system("ls");`)}'`],
    ["backticks", `perl -e '${fill("`a` ")}'`],
    ["one long word", `node -e 'child_process;exec("ls");${fill("x")}'`],
    ["open comments", `node -e 'child_process;exec("ls");${fill("/* ")}'`],
  ];
  for (const [name, command] of shapes)
    it(name, () => {
      const start = process.cpuUsage();
      computedSpawnRefusal(shellRunTexts(command), command);
      const { user, system } = process.cpuUsage(start);
      assert.ok((user + system) / 1e6 < 2, `${(user + system) / 1e6} s of CPU`);
    });
  it("refuses more process calls than it reads", () => {
    assert.match(computedSpawn(`os.system("ls");`.repeat(300), "python") ?? "", /more than 256/);
  });
});

describe("computedSpawnRefusal: which text of a command is a program", () => {
  const refusal = (command: string) => computedSpawnRefusal(shellRunTexts(command), command);

  it("names the call and the language, and carries its class", () => {
    const found = refusal(`python3 -c 'import os; os.system(c)'`);
    assert.equal(found?.refusal, "computed command in inline code");
    assert.match(found?.reason ?? "", /os\.system in inline python code/);
  });
  it("reads a here-document an interpreter runs, and a nested shell", () => {
    assert.ok(refusal(`python3 - <<'EOF'\nimport os\nos.system(c)\nEOF`));
    assert.ok(refusal(`bash -c "python3 -c 'import os; os.system(c)'"`));
  });
  it("refuses code past the bound: as written, and grown by the names written into it", () => {
    const padded = `python3 -c 'import os\n#${"x".repeat(100_001)}\nos.system(c)'`;
    assert.match(refusal(padded)?.reason ?? "", /too long/);
    const grown = `python3 -c 'import os as o\n${"o.system(1);".repeat(8_000)}\no.system(c)'`;
    assert.ok(grown.length < 100_000);
    assert.match(refusal(grown)?.reason ?? "", /too long/);
    assert.equal(refusal(`echo ${"x".repeat(100_001)}`), null);
  });
  it("leaves here-documents that are data", () => {
    assert.equal(refusal(`cat > run.py <<'EOF'\nimport os\nos.system(c)\nEOF`), null);
    assert.equal(refusal(`cat > n.md <<'EOF'\npython3 -c 'import os; os.system(c)'\nEOF`), null);
  });
  it("leaves text that only names one, and a program in a file", () => {
    assert.equal(refusal(`grep -rn "python3 -c 'os.system(c)'" src`), null);
    assert.equal(refusal(`python3 run.py`), null);
  });
});

describe("gate-bash refuses a computed command in inline code", () => {
  const deps: GateDeps = {
    runTriage: async (type, target) => ({ type, target, passed: true, output: "TRIAGE PASSED" }),
    recordPass: async () => {},
    recordBins: async () => {},
  };
  it("refuses, with the class whose next step the agent can take", async () => {
    const verdict = await decideBashGate(
      `python3 -c 'import os,sys; os.system(sys.argv[1])' x`,
      deps,
    );
    assert.equal(verdict.block, true);
    assert.equal(verdict.block && verdict.refusal, "computed command in inline code");
  });
  it("passes inline code that starts no process", async () => {
    for (const command of [
      `python3 -c 'import json,sys; print(json.load(sys.stdin)["a"])'`,
      `node -p 'require("./package.json").version'`,
      `perl -pi -e 's/foo/bar/' a.txt`,
    ]) {
      assert.equal((await decideBashGate(command, deps)).block, false, command);
    }
  });
});
