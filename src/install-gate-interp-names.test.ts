import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { nodeModuleNames, nodeNames, pythonNames } from "./install-gate-interp-names.js";

describe("pythonNames writes an imported call back to its plain name", () => {
  const cases: [string, string][] = [
    ["import subprocess as sp; sp.run(c)", "import subprocess as sp; subprocess.run(c)"],
    ["from subprocess import run; run(c)", "from subprocess import run; subprocess.run(c)"],
    ["from os import system as s; s(c)", "from os import system as s; os.system(c)"],
    ["__import__('os').system(c)", "os.system(c)"],
    ["from os import path; path(c)", "from os import path; path(c)"],
    ["run(c); app.run(c)", "run(c); app.run(c)"],
    [
      "from os import path\nfrom subprocess import run\nrun(c)",
      "from os import path\nfrom subprocess import run\nsubprocess.run(c)",
    ],
    [
      "import os as o; import subprocess as o; o.system(c)",
      "import os as o; import subprocess as o; os.system(c)",
    ],
  ];
  for (const [code, expected] of cases) {
    it(code, () => assert.equal(pythonNames(code), expected));
  }
});

describe("nodeNames writes a renamed child_process import back to its own name", () => {
  const cases: [string, string][] = [
    ["const {execSync: sh} = require('child_process'); sh(c)", "execSync(c)"],
    ["import { exec as e } from 'node:child_process'; e(c)", "exec(c)"],
    ["const s = require('child_process').spawnSync; s(c)", "spawnSync(c)"],
    ["const {readFileSync: sh} = require('fs'); sh(c)", "sh(c)"],
  ];
  for (const [code, end] of cases) {
    it(code, () => assert.ok(nodeNames(code).endsWith(`; ${end}`), nodeNames(code)));
  }
});

describe("the names bound to the whole child_process module", () => {
  it("reads require and import", () => {
    const code = `const cp = require("child_process"); const f = require("fs")`;
    assert.deepEqual([...nodeModuleNames(nodeNames(code))], ["child_process", "cp"]);
    assert.ok(nodeModuleNames(`import * as run from 'node:child_process'`).has("run"));
  });
  it("writes the module itself by its name, however it is spaced", () => {
    const code = `(await import( ${" ".repeat(300)}'node:child_process')).exec(c)`;
    assert.equal(nodeNames(code), "(child_process).exec(c)");
  });
});
