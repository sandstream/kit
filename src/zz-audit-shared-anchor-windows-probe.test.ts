/**
 * THROWAWAY Windows probe (never merged). npm test gives every test file one shared
 * KIT_AUDIT_ANCHOR_DIR and KIT_AUDIT_ANCHOR=0. Appends with KIT_AUDIT_ANCHOR=0 still read the
 * shared audit-anchor.json before writing. Do concurrent seals into that index lose appends?
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { performance } from "node:perf_hooks";
import { makeMatrixProject } from "./read-only-surface-matrix.test-support.js";

const CLI = resolve(import.meta.dirname, "cli.js");
const AUDIT = pathToFileURL(resolve(import.meta.dirname, "audit.js")).href;

function records(dir: string): number {
  const path = join(dir, ".kit-audit.jsonl");
  if (!statSync(path, { throwIfNoEntry: false })?.isFile()) return 0;
  return readFileSync(path, "utf8").split("\n").filter(Boolean).length;
}

/** A child that seals fresh logs into the shared index until killed. */
function writer(anchorDir: string) {
  const script = `
    import { appendAuditEventDirect } from ${JSON.stringify(AUDIT)};
    import { mkdtempSync, rmSync } from "node:fs"; import { join } from "node:path"; import { tmpdir } from "node:os";
    const keep = [];
    for (;;) {
      const d = mkdtempSync(join(tmpdir(), "kit-probe-w-"));
      await appendAuditEventDirect({ operation: "w", environment: "t", success: true, metadata: {} }, { cwd: d });
      keep.push(d); if (keep.length > 5) rmSync(keep.shift(), { recursive: true, force: true });
    }`;
  const env: NodeJS.ProcessEnv = { ...process.env, KIT_AUDIT_ANCHOR_DIR: anchorDir };
  delete env.KIT_AUDIT_ANCHOR;
  const child = spawn(process.execPath, ["--input-type=module", "-e", script], { env, stdio: ["ignore", "ignore", "pipe"] });
  let err = "";
  child.stderr.on("data", (b: Buffer) => (err += b.toString()));
  return { child, err: () => err };
}

function cliReader(anchorDir: string, i: number): Promise<string | null> {
  const dir = makeMatrixProject();
  const home = mkdtempSync(join(tmpdir(), "kit-ro-probe-home-"));
  const started = performance.now();
  return new Promise((done) => {
    const child = spawn(process.execPath, [CLI, "agent-config"], {
      cwd: dir,
      env: {
        ...process.env, CI: "true", HOME: home, USERPROFILE: home, KIT_HIDE_HOOK_SKIP_BANNER: "1",
        KIT_IDENTITY_DIR: join(home, ".kit"), KIT_MEMORY_DIR: join(home, ".kit", "memory"),
        KIT_READ_ONLY: "1", KIT_AUDIT_ANCHOR: "0", KIT_AUDIT_ANCHOR_DIR: anchorDir,
      },
    });
    let stderr = "";
    child.stderr.on("data", (b: Buffer) => (stderr += b.toString()));
    child.stdout.resume();
    child.on("close", (code) => {
      const ms = Math.round(performance.now() - started);
      const n = records(dir);
      rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      done(n === 1 ? null : `cli round ${i}: exit=${code} ms=${ms} records=${n}\n${stderr}`);
    });
  });
}

function inProcessReader(anchorDir: string, rounds: number): Promise<string[]> {
  const script = `
    import { appendAuditEventDirect } from ${JSON.stringify(AUDIT)};
    import { mkdtempSync, rmSync, readFileSync } from "node:fs"; import { join } from "node:path"; import { tmpdir } from "node:os";
    const fails = [];
    for (let i = 0; i < ${rounds}; i++) {
      const d = mkdtempSync(join(tmpdir(), "kit-probe-r-"));
      let msg = ""; const orig = console.error; console.error = (...a) => { msg += a.join(" "); };
      const t = performance.now();
      const ok = await appendAuditEventDirect({ operation: "r", environment: "t", success: false, metadata: {} }, { cwd: d });
      console.error = orig;
      if (!ok) fails.push("in-process i=" + i + " ms=" + Math.round(performance.now() - t) + " " + msg);
      rmSync(d, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
    process.stdout.write(JSON.stringify(fails));`;
  const env = { ...process.env, KIT_AUDIT_ANCHOR: "0", KIT_AUDIT_ANCHOR_DIR: anchorDir };
  return new Promise((done) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script], { env });
    let out = "", err = "";
    child.stdout.on("data", (b: Buffer) => (out += b.toString()));
    child.stderr.on("data", (b: Buffer) => (err += b.toString()));
    child.on("close", () => {
      try { done(JSON.parse(out) as string[]); } catch { done([`reader crashed: ${err.slice(0, 500)}`]); }
    });
  });
}

describe("windows probe: shared anchor index under concurrent seals", () => {
  it("D: in-process appends with KIT_AUDIT_ANCHOR=0 while 2 writers seal", { timeout: 900_000 }, async () => {
    const anchorDir = mkdtempSync(join(tmpdir(), "kit-test-anchors-"));
    const writers = [writer(anchorDir), writer(anchorDir)];
    try {
      const results = await Promise.all([0, 1, 2].map(() => inProcessReader(anchorDir, 150)));
      const failures = results.flat();
      for (const f of failures) console.log(`PROBE-D FAILURE ${f}`);
      let sealed = -1;
      try { sealed = Object.keys(JSON.parse(readFileSync(join(anchorDir, "audit-anchor.json"), "utf8")) as object).length; } catch { /* none */ }
      console.log(`PROBE-D index records=${sealed}`);
      console.log(`PROBE-D failures=${failures.length} of 450; writer stderr: ${writers.map((w) => w.err().slice(0, 300)).join(" || ")}`);
      assert.deepEqual(failures, []);
    } finally {
      for (const w of writers) w.child.kill();
      rmSync(anchorDir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
  });

  it("E: the read-only CLI refusal while 2 writers seal", { timeout: 900_000 }, async () => {
    const anchorDir = mkdtempSync(join(tmpdir(), "kit-test-anchors-"));
    const writers = [writer(anchorDir), writer(anchorDir)];
    try {
      const failures: string[] = [];
      for (let i = 0; i < 60; i += 3) {
        const batch = await Promise.all([0, 1, 2].map((k) => cliReader(anchorDir, i + k)));
        failures.push(...batch.filter((f): f is string => f !== null));
      }
      for (const f of failures) console.log(`PROBE-E FAILURE ${f}`);
      console.log(`PROBE-E failures=${failures.length} of 60`);
      assert.deepEqual(failures, []);
    } finally {
      for (const w of writers) w.child.kill();
      rmSync(anchorDir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
  });
});
