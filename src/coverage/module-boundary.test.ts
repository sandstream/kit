import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

const SRC_ROOT = join(process.cwd(), "src");

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "coverage") continue;
      out.push(...collectTsFiles(full));
    } else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
      out.push(full);
    }
  }
  return out;
}

const IMPORT_RE =
  /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']*coverage\/[^"']+)["']|require\(\s*["']([^"']*coverage\/[^"']+)["']\s*\)/g;

describe("coverage module boundary (ADR-0003)", () => {
  it("non-coverage production files import only coverage/module.js", () => {
    const violations: string[] = [];
    for (const file of collectTsFiles(SRC_ROOT)) {
      const content = readFileSync(file, "utf-8");
      const rel = relative(SRC_ROOT, file).replace(/\\/g, "/");
      for (const match of content.matchAll(IMPORT_RE)) {
        const spec = match[1] ?? match[2] ?? "";
        if (!spec.endsWith("coverage/module.js")) {
          violations.push(`${rel}: ${spec}`);
        }
      }
    }
    assert.deepEqual(
      violations,
      [],
      `direct imports into src/coverage/* internals found:\n${violations.join("\n")}`,
    );
  });

  it("check path imports nothing from src/coverage/ at all", () => {
    const violations: string[] = [];
    for (const file of collectTsFiles(SRC_ROOT)) {
      const rel = relative(SRC_ROOT, file).replace(/\\/g, "/");
      const isCheckPath = /^check.*\.ts$/.test(rel) || rel === "commands/check.ts";
      if (!isCheckPath) continue;
      const content = readFileSync(file, "utf-8");
      if (/coverage\//.test(content) && /(?:from|require\()\s*["'][^"']*coverage\//.test(content)) {
        violations.push(rel);
      }
    }
    assert.deepEqual(violations, [], `check path imported coverage: ${violations.join(", ")}`);
  });
});
