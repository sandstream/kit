/**
 * The slim gate entry (`dist/gate.js`) on its own terms: what it loads, that a load fault denies,
 * and that Node's compile cache can be missing, unwritable or corrupt without changing an answer.
 * Its parity with `dist/cli.js` is gate-run.test.ts.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";

const DIST = dirname(fileURLToPath(import.meta.url));
const DENY = {
  tool_name: "Bash",
  tool_input: { command: "npm --frobnicate thing install gate-fixture" },
};

/** Every module a file reaches through static `import`/`export … from`, with who imported it. */
function staticGraph(start: string): Map<string, string | null> {
  const seen = new Map<string, string | null>();
  const queue: Array<[string, string | null]> = [[start, null]];
  const spec = /^\s*(?:import|export)\s+(?:[^"';]*?\sfrom\s+)?["']([^"']+)["']/gm;
  while (queue.length > 0) {
    const [file, from] = queue.shift()!;
    if (seen.has(file)) continue;
    seen.set(file, from);
    for (const m of readFileSync(file, "utf8").matchAll(spec)) {
      const target = m[1];
      if (target.startsWith(".")) queue.push([resolve(dirname(file), target), file]);
      else if (!seen.has(target)) seen.set(target, file);
    }
  }
  return seen;
}

function gate(script: string, home: string, args: string[] = [], env: Record<string, string> = {}) {
  const cwd = mkdtempSync(join(tmpdir(), "kit-gate-entry-cwd-"));
  try {
    return spawnSync(process.execPath, [script, "gate-bash", ...args], {
      cwd,
      input: JSON.stringify(DENY),
      encoding: "utf-8",
      env: { ...process.env, HOME: home, USERPROFILE: home, KIT_AUDIT_ANCHOR: "0", ...env },
      timeout: 60_000,
    });
  } finally {
    rmTemp(cwd);
  }
}

describe("dist/gate.js loads only what a gate needs", () => {
  it("reaches neither cli.js, node:sqlite nor zod through a static import", () => {
    for (const start of ["gate.js", "gate-run.js"]) {
      const graph = staticGraph(join(DIST, start));
      for (const banned of [join(DIST, "cli.js"), "node:sqlite", "zod", "smol-toml"]) {
        assert.equal(
          graph.has(banned),
          false,
          `${start} reaches ${banned} via ${graph.get(banned)}`,
        );
      }
    }
  });

  it("imports only node builtins itself, so the cache is on before any kit module compiles", () => {
    const own = [...staticGraph(join(DIST, "gate.js")).keys()].slice(1);
    assert.deepEqual(
      own.filter((m) => !m.startsWith("node:")),
      [],
    );
  });
});

describe("a fault while loading the gate denies", () => {
  it("exits 2 with the reason on stderr, and gives Cline its stdout verdict", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gate-entry-"));
    t.after(() => rmTemp(dir));
    copyFileSync(join(DIST, "gate.js"), join(dir, "gate.js")); // no gate-run.js beside it
    const plain = gate(join(dir, "gate.js"), dir);
    assert.equal(plain.status, 2, plain.stderr);
    assert.match(plain.stderr, /kit gate-bash: BLOCKED — gate error \(fail-closed\)/);
    const cline = gate(join(dir, "gate.js"), dir, ["--format", "cline"]);
    assert.equal(cline.status, 2);
    const agy = gate(join(dir, "gate.js"), dir, ["--format", "antigravity"]);
    assert.equal(agy.status, 0);
    assert.equal(JSON.parse(agy.stdout.trim()).decision, "deny");
    assert.equal(JSON.parse(cline.stdout).cancel, true);
  });

  it("also when a gate module throws while it loads", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gate-entry-"));
    t.after(() => rmTemp(dir));
    copyFileSync(join(DIST, "gate.js"), join(dir, "gate.js"));
    writeFileSync(join(dir, "gate-run.js"), 'throw new Error("module load fault");\n');
    const r = gate(join(dir, "gate.js"), dir, ["--format=gemini"]);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /module load fault/);
    assert.equal(JSON.parse(r.stdout).decision, "deny");
  });
});

describe("Node's compile cache never changes a verdict", () => {
  const cacheDir = (home: string) => join(home, ".kit", "cache", "node-compile");
  const reference = (home: string) =>
    gate(join(DIST, "gate.js"), home, [], { NODE_DISABLE_COMPILE_CACHE: "1" });

  it("is written under ~/.kit/cache, and a corrupt cache gives the same answer", (t) => {
    const home = mkdtempSync(join(tmpdir(), "kit-gate-cache-"));
    t.after(() => rmTemp(home));
    const first = gate(join(DIST, "gate.js"), home);
    assert.equal(first.status, 2, first.stderr);
    assert.ok(existsSync(cacheDir(home)), "no compile cache was written");
    const files: string[] = [];
    const walk = (d: string) => {
      for (const name of readdirSync(d)) {
        const p = join(d, name);
        if (statSync(p).isDirectory()) walk(p);
        else files.push(p);
      }
    };
    walk(cacheDir(home));
    assert.ok(files.length > 0, "the compile cache is empty");
    for (const f of files) writeFileSync(f, "garbage, not a V8 code cache");
    const corrupt = gate(join(DIST, "gate.js"), home);
    const off = reference(home);
    assert.deepEqual([corrupt.status, corrupt.stdout], [off.status, off.stdout]);
    assert.equal(
      corrupt.stderr.replace(/\(node:\d+\)/g, ""),
      off.stderr.replace(/\(node:\d+\)/g, ""),
    );
  });

  it("an unwritable cache location gives the same answer", (t) => {
    const home = mkdtempSync(join(tmpdir(), "kit-gate-cache-"));
    t.after(() => rmTemp(home));
    mkdirSync(join(home, ".kit", "cache"), { recursive: true });
    writeFileSync(cacheDir(home), "a file where the cache directory should be");
    const blocked = gate(join(DIST, "gate.js"), home);
    const off = reference(home);
    assert.deepEqual([blocked.status, blocked.stdout], [off.status, off.stdout]);
    assert.equal(
      blocked.stderr.replace(/\(node:\d+\)/g, ""),
      off.stderr.replace(/\(node:\d+\)/g, ""),
    );
  });
});
