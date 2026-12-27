/**
 * Enforces the internal memory module boundary (modules plan, phase 2c).
 *
 * Production files outside `src/memory/` and `src/commands/memory*` must import
 * through `src/memory/module.js`, not internal `src/memory/*` modules.
 *
 * Exception: `src/display-text.ts` is reached by `gate-run.js` on the fast
 * gate startup path and must not pull `smol-toml` or SQLite via `module.js`.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const SRC_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MEMORY_DIR = join(SRC_ROOT, "memory");
const MODULE_ENTRY = join(MEMORY_DIR, "module.js");

const ALLOWED_DIRECT_IMPORTS = new Map<string, Set<string>>([
  ["display-text.ts", new Set([join("memory", "injection.js")])],
]);

function walkProductionTs(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      if (full === MEMORY_DIR) continue;
      walkProductionTs(full, out);
      continue;
    }
    if (!entry.endsWith(".ts")) continue;
    if (
      entry.endsWith(".d.ts") ||
      entry.endsWith(".test.ts") ||
      entry.endsWith(".test-support.ts")
    ) {
      continue;
    }
    out.push(full);
  }
  return out;
}

function toPosixRel(absPath: string): string {
  return relative(SRC_ROOT, absPath).split(sep).join("/");
}

function isMemoryCommand(relPath: string): boolean {
  return relPath === "commands/memory.ts" || relPath.startsWith("commands/memory-");
}

function findInternalMemoryImports(filePath: string): string[] {
  const source = readFileSync(filePath, "utf8");
  const hits: string[] = [];
  const pattern = /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/g;
  for (const match of source.matchAll(pattern)) {
    const spec = match[1];
    if (!spec || !spec.startsWith(".")) continue;
    const target = resolve(dirname(filePath), spec);
    if (!target.startsWith(`${MEMORY_DIR}${sep}`)) continue;
    if (target === MODULE_ENTRY) continue;
    hits.push(relative(SRC_ROOT, target));
  }
  return hits;
}

describe("memory module import boundary (phase 2c)", () => {
  it("prevents external production files from importing src/memory/* internals", () => {
    const violations: string[] = [];
    for (const filePath of walkProductionTs(SRC_ROOT)) {
      const rel = toPosixRel(filePath);
      if (isMemoryCommand(rel)) continue;
      const allowed = ALLOWED_DIRECT_IMPORTS.get(rel);
      for (const target of findInternalMemoryImports(filePath)) {
        if (allowed?.has(target)) continue;
        violations.push(`${rel} -> ${target.split(sep).join("/")}`);
      }
    }
    assert.deepEqual(
      violations,
      [],
      `Direct src/memory/* imports found:\n${violations.join("\n")}`,
    );
  });
});
