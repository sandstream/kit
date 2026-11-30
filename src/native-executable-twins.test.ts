/**
 * `src/utils/native-executable.ts` (`kit agent-audit`) and `skill_binaries.py` (`kit triage skill`)
 * name the same formats from the same headers. kit-research `trojanpony-fake-improved-skills-vs-kit`.
 */
import { before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { fileExecutableFormat } from "./utils/native-executable.js";
import { HEADER_CASES } from "./utils/native-executable.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { warmPython } from "./python-warmup.test-support.js";

before(() => warmPython());
const exec = promisify(execFile);
const BINARIES_PY = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  "triage",
  "scripts",
  "skill_binaries.py",
);
const PY = [
  "import importlib.util, json, sys",
  "spec = importlib.util.spec_from_file_location('b', sys.argv[1])",
  "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)",
  "print(json.dumps([m.file_format(p) for p in sys.argv[2:]]))",
].join("\n");

describe("native executable formats, TypeScript and Python", () => {
  it("Python's skill_binaries.py agrees on every file", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-native-exec-"));
    t.after(() => rmTemp(dir));
    const paths = HEADER_CASES.map(([name, bytes]) => {
      const p = join(dir, name);
      writeFileSync(p, bytes);
      return p;
    });
    let out: string;
    try {
      out = (await exec("python3", ["-I", "-c", PY, BINARIES_PY, ...paths], { timeout: 30_000 }))
        .stdout;
    } catch (err) {
      if ((err as { code?: string }).code === "ENOENT")
        return t.skip("python3 not installed: skill_binaries.py is NOT verified in this run");
      throw err;
    }
    const py = JSON.parse(out) as (string | null)[];
    HEADER_CASES.forEach(([name, , format], i) => {
      assert.equal(py[i], format, `python ${name}`);
      assert.equal(fileExecutableFormat(paths[i]!), format, `ts ${name}`);
    });
  });
});
