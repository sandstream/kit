/**
 * THROWAWAY Windows probe (never merged). Reproduces the first refusal append of the read-only
 * matrix under load and prints every failure's stderr, wall time, and the SQLite codes seen.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { setTimeout as delay } from "node:timers/promises";
import { makeMatrixProject } from "./read-only-surface-matrix.test-support.js";
import { openSqlite } from "./utils/sqlite.js";

const CLI = resolve(import.meta.dirname, "cli.js");
const ROUNDS = Number(process.env.KIT_PROBE_ROUNDS ?? 48);
const PARALLEL = 4;

function refusals(dir: string): number {
  const path = join(dir, ".kit-audit.jsonl");
  if (!statSync(path, { throwIfNoEntry: false })?.isFile()) return 0;
  return readFileSync(path, "utf8").split("\n").filter((l) => l.includes("read-only-mode-refusal")).length;
}

function once(i: number): Promise<string | null> {
  const dir = makeMatrixProject();
  const home = mkdtempSync(join(tmpdir(), "kit-ro-probe-home-"));
  const started = performance.now();
  return new Promise((done) => {
    const child = spawn(process.execPath, [CLI, "agent-config"], {
      cwd: dir,
      env: {
        ...process.env,
        CI: "true",
        HOME: home,
        USERPROFILE: home,
        KIT_HIDE_HOOK_SKIP_BANNER: "1",
        KIT_IDENTITY_DIR: join(home, ".kit"),
        KIT_MEMORY_DIR: join(home, ".kit", "memory"),
        KIT_READ_ONLY: "1",
      },
    });
    let stderr = "";
    child.stderr.on("data", (b: Buffer) => (stderr += b.toString()));
    child.stdout.resume();
    child.on("close", (code) => {
      const ms = Math.round(performance.now() - started);
      const n = refusals(dir);
      rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      console.log(`PROBE-A round=${i} exit=${code} ms=${ms} records=${n}`);
      done(n === 1 ? null : `round ${i}: exit=${code} ms=${ms} records=${n}\n${stderr}`);
    });
  });
}

describe("windows probe: first refusal append", () => {
  it("A: CLI first append in a fresh project and HOME, 4 at a time", { timeout: 900_000 }, async () => {
    const failures: string[] = [];
    for (let i = 0; i < ROUNDS; i += PARALLEL) {
      const batch = await Promise.all(
        Array.from({ length: Math.min(PARALLEL, ROUNDS - i) }, (_, k) => once(i + k)),
      );
      failures.push(...batch.filter((f): f is string => f !== null));
    }
    for (const f of failures) console.log(`PROBE-A FAILURE ${f}`);
    assert.deepEqual(failures, []);
  });

  it("B: BEGIN IMMEDIATE on a brand-new lock file, codes seen per attempt", { timeout: 900_000 }, async () => {
    const report: string[] = [];
    await Promise.all(
      Array.from({ length: PARALLEL }, async (_, w) => {
        for (let i = 0; i < 100; i++) {
          const dir = mkdtempSync(join(tmpdir(), "kit-probe-lock-"));
          const path = join(dir, ".kit-audit.jsonl.lock.sqlite");
          const started = performance.now();
          const codes: string[] = [];
          let ok = false;
          let db;
          try {
            db = openSqlite(path);
            db.exec("PRAGMA busy_timeout = 0");
            while (performance.now() - started < 5000) {
              try {
                db.exec("BEGIN IMMEDIATE");
                ok = true;
                break;
              } catch (error) {
                const e = error as { code?: string; errcode?: number; message?: string };
                codes.push(`${e.errcode}:${e.message}`);
                await delay(20);
              }
            }
          } catch (error) {
            codes.push(`open:${String(error)}`);
          } finally {
            db?.close();
            rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
          }
          const ms = Math.round(performance.now() - started);
          if (!ok || codes.length > 0) {
            report.push(`worker=${w} i=${i} ok=${ok} ms=${ms} attempts=${codes.length} codes=${[...new Set(codes)].join(" | ")}`);
          }
        }
      }),
    );
    for (const r of report) console.log(`PROBE-B ${r}`);
    assert.deepEqual(report, []);
  });

  it("C: appendAuditEventDirect into fresh dirs, in-process", { timeout: 900_000 }, async () => {
    const { appendAuditEventDirect } = await import("./audit.js");
    const failures: string[] = [];
    const original = console.error;
    for (let i = 0; i < 100; i++) {
      const dir = mkdtempSync(join(tmpdir(), "kit-probe-proj-"));
      const anchor = mkdtempSync(join(tmpdir(), "kit-probe-anchor-"));
      process.env.KIT_AUDIT_ANCHOR_DIR = join(anchor, ".kit");
      let captured = "";
      console.error = (...a: unknown[]) => {
        captured += a.map(String).join(" ") + "\n";
      };
      const started = performance.now();
      const ok = await appendAuditEventDirect(
        { operation: "read-only-mode-refusal", environment: "test", success: false, metadata: {} },
        { cwd: dir },
      );
      console.error = original;
      const ms = Math.round(performance.now() - started);
      if (!ok || refusals(dir) !== 1) failures.push(`i=${i} ok=${ok} ms=${ms} ${captured}`);
      rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      rmSync(anchor, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
    delete process.env.KIT_AUDIT_ANCHOR_DIR;
    for (const f of failures) console.log(`PROBE-C FAILURE ${f}`);
    assert.deepEqual(failures, []);
  });
});
