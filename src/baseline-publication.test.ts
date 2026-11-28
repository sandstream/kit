import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative } from "node:path";
import { it, type TestContext } from "node:test";
import { BASELINE_FILE, saveBaseline, type Baseline } from "./baseline.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const generated = "1970-01-01T00:00:00.000Z";

async function fixture(t: TestContext) {
  const dir = await fs.realpath(await fs.mkdtemp(join(tmpdir(), "kit-baseline-publish-")));
  t.after(() => rmTemp(dir));
  const path = join(dir, BASELINE_FILE);
  const before = Buffer.from(
    JSON.stringify({
      version: 1,
      generated,
      categories: { scan: { findings: ["fixture-prior"] } },
    }) + "\r\n",
  );
  await fs.writeFile(path, before);
  const next: Baseline = {
    version: 1,
    generated,
    categories: { scan: { findings: ["fixture-next"] } },
  };
  return { dir, path, before, next };
}

function stagingContent(dir: string, path: unknown): boolean {
  if (typeof path !== "string" || basename(path) !== "content") return false;
  const staging = dirname(path);
  return basename(staging).startsWith(".kit-baseline-") && relative(dir, dirname(staging)) === "";
}

async function assertUnpublished({ dir, path, before, next }: Awaited<ReturnType<typeof fixture>>) {
  assert.deepEqual(await fs.readFile(path), before);
  assert.equal(next.generated, generated);
  assert.deepEqual(await fs.readdir(dir), [BASELINE_FILE]);
}

it("keeps the prior baseline after a partial staging write and removes the staging directory", async (t) => {
  const f = await fixture(t);
  const write = fs.writeFile;
  let wrotePartial = false;
  const probe = t.mock.method(fs, "writeFile", async (...args: Parameters<typeof fs.writeFile>) => {
    const [file, , options] = args;
    if (typeof file === "string" && (file === f.path || stagingContent(f.dir, file))) {
      await write(file, "{partial fixture", options);
      wrotePartial = true;
      throw Object.assign(new Error("fixture write failure"), { code: "EIO" });
    }
    return write(...args);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(saveBaseline(f.next, f.dir));
  } finally {
    probe.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(wrotePartial, true);
  await assertUnpublished(f);
});

it("retains the previous baseline and creates no audit record when rename returns EPERM", async (t) => {
  const f = await fixture(t);
  const rename = fs.rename;
  let attemptedPublication = false;
  const probe = t.mock.method(fs, "rename", async (...args: Parameters<typeof fs.rename>) => {
    const [file, destination] = args;
    if (destination !== f.path) return rename(...args);
    assert.ok(stagingContent(f.dir, file));
    assert.deepEqual(await fs.readFile(f.path), f.before);
    const staged = JSON.parse(await fs.readFile(file, "utf8")) as Baseline;
    assert.deepEqual(staged.categories, f.next.categories);
    assert.ok(!(await fs.readdir(f.dir)).includes(".kit-audit.jsonl"));
    attemptedPublication = true;
    throw Object.assign(new Error("fixture rename failure"), { code: "EPERM" });
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(saveBaseline(f.next, f.dir));
  } finally {
    probe.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(attemptedPublication, true);
  await assertUnpublished(f);
});
