import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");

function project(t: TestContext, lockfile: boolean): string {
  const root = mkdtempSync(join(tmpdir(), "kit-sbom-cbom-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "app.py"), 'import hashlib\nh = hashlib.md5(b"x")\n');
  if (lockfile)
    writeFileSync(
      join(root, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: { "": { name: "x" }, "node_modules/zod": { version: "3.23.0" } },
      }),
    );
  return root;
}

async function sbom(cwd: string, ...args: string[]) {
  const env = { ...process.env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_NO_UPDATE_CHECK: "1" };
  return promisify(execFile)(process.execPath, [CLI, "sbom", ...args], { cwd, env }).then(
    (r) => ({ code: 0, ...r }),
    (e: { code: number; stdout: string; stderr: string }) => e,
  );
}

describe("kit sbom --cbom (compiled CLI)", () => {
  it("adds the project's algorithms to the library SBOM as CycloneDX 1.6", async (t) => {
    const r = await sbom(project(t, true), "--cbom");
    assert.equal(r.code, 0, r.stderr);
    const bom = JSON.parse(r.stdout) as { specVersion: string; components: { name: string }[] };
    assert.equal(bom.specVersion, "1.6");
    assert.deepEqual(
      bom.components.map((x) => x.name),
      ["zod", "MD5"],
    );
  });

  it("lists the algorithms of a project without an npm lockfile, and says so", async (t) => {
    const r = await sbom(project(t, false), "--cbom");
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stderr, /no package-lock\.json; no library components/);
    const bom = JSON.parse(r.stdout) as { components: { name: string }[] };
    assert.deepEqual(
      bom.components.map((x) => x.name),
      ["MD5"],
    );
  });

  it("refuses --cbom with --format spdx", async (t) => {
    const r = await sbom(project(t, true), "--cbom", "--format", "spdx");
    assert.equal(r.code, 1);
    assert.match(r.stderr, /--cbom writes CycloneDX 1\.6 only/);
  });

  it("leaves the default SBOM unchanged", async (t) => {
    const r = await sbom(project(t, true));
    assert.equal(r.code, 0, r.stderr);
    const bom = JSON.parse(r.stdout) as { specVersion: string; components: unknown[] };
    assert.equal(bom.specVersion, "1.5");
    assert.equal(bom.components.length, 1);
  });
});
