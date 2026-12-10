#!/usr/bin/env node
/**
 * `dist/gate.js`: the slim entry the PreToolUse hooks run (`node gate.js gate-bash`), instead of
 * `dist/cli.js`. Plan: docs/plans/2026-11-26-fast-gate-startup-plan.md, Phases 1 and 2.
 *
 * Two things happen here, in this order, and nothing else:
 *
 * 1. Node's on-disk compile cache is switched on (`module.enableCompileCache`, Node 22.1 and
 *    later), under `~/.kit/cache/node-compile`. It changes how fast modules load, never what they
 *    do: Node checks each entry against the source and recompiles on a mismatch, and a cache it
 *    cannot read or write is skipped. On a Node without the call, or on any error, the gate runs
 *    without a cache. `NODE_DISABLE_COMPILE_CACHE=1` turns it off.
 * 2. The gate dispatcher (`gate-run.js`) is loaded. Only node builtins are imported statically,
 *    so the cache is on before the first kit module compiles, and a fault while loading the gate's
 *    modules is caught here and DENIES: exit 2, or the stdout verdict of a harness that reads one.
 *    Exit 1 would let the tool call run (kit-research#233 E3).
 */
import { writeSync } from "node:fs";
import * as nodeModule from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";

function enableCompileCache(): void {
  try {
    const enable = (nodeModule as { enableCompileCache?: (dir?: string) => unknown })
      .enableCompileCache;
    if (typeof enable === "function") enable(join(homedir(), ".kit", "cache", "node-compile"));
  } catch {
    /* no cache: the gate runs as it would without one */
  }
}

/** The `--format` value (`--format x` or `--format=x`), as commands/gate.ts reads it. */
function format(argv: readonly string[]): string {
  const eq = argv.find((a) => a.startsWith("--format="));
  if (eq) return eq.slice("--format=".length);
  const i = argv.indexOf("--format");
  return i !== -1 && i + 1 < argv.length ? argv[i + 1] : "";
}

/** Deny after the gate's modules failed to load. Uses only what this file already holds. */
function denyLoadFault(err: unknown): never {
  let detail = "unprintable error";
  try {
    detail = err instanceof Error ? err.message : String(err);
  } catch {
    /* keep the fixed text */
  }
  const gate = process.argv[2] ?? "gate";
  const reason = `kit ${gate}: gate error (fail-closed): ${detail}`;
  try {
    const fmt = format(process.argv);
    if (fmt === "cline") {
      writeSync(1, `${JSON.stringify({ cancel: true, errorMessage: reason })}\n`);
      process.exit(0);
    }
    if (fmt === "antigravity") {
      writeSync(1, `${JSON.stringify({ decision: "deny", reason })}\n`);
      process.exit(0);
    }
    if (fmt === "gemini") {
      writeSync(1, `${JSON.stringify({ decision: "deny", reason })}\n`);
    }
    writeSync(2, `kit ${gate}: BLOCKED — gate error (fail-closed): ${detail}\n`);
  } catch {
    /* nothing left to write with; the exit code below still denies */
  }
  process.exit(2);
}

enableCompileCache();
try {
  const { runGateEntry } = await import("./gate-run.js");
  await runGateEntry();
} catch (err) {
  denyLoadFault(err);
}
