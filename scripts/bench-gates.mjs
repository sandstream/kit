// Start-up latency of the PreToolUse gates, through `dist/cli.js` and through the slim
// `dist/gate.js` entry (docs/plans/2026-11-26-fast-gate-startup-plan.md).
//
//   node scripts/bench-gates.mjs [--runs N] [--warmup N] [--json]
//
// Each gate gets a representative allowed tool call on stdin, run N times in a fresh git repository
// with its own HOME, and the script prints the median and p95 wall time per gate and entry. It only
// measures: it never gates CI, and it needs nothing beyond node (no hyperfine, no dependency).
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const option = (name, fallback) => {
  const i = args.indexOf(name);
  return i !== -1 && args[i + 1] ? Number(args[i + 1]) : fallback;
};
const RUNS = option("--runs", 40);
const WARMUP = option("--warmup", 3);

const BASH = { tool_name: "Bash", tool_input: { command: "ls -la src" }, session_id: "bench" };
const WRITE = {
  tool_name: "Write",
  tool_input: { file_path: "src/a.ts", content: "export const a = 1;\n" },
  session_id: "bench",
};
const GATES = [
  ["gate-bash", BASH],
  ["gate-env", WRITE],
  ["gate-egress", BASH],
  // With no signed scope a Write is always refused; a Read is what passes through it.
  ["gate-fs", { tool_name: "Read", tool_input: { file_path: "src/a.ts" }, session_id: "bench" }],
  ["gate-limits", { tool_name: "Read", tool_input: {}, session_id: "bench" }],
  [
    "gate-mcp",
    {
      tool_name: "mcp__github__create_pull_request",
      tool_input: { owner: "o", repo: "r", title: "t", body: "text ".repeat(400) },
      session_id: "bench",
    },
  ],
];

// Each entry: label, script, extra environment. `gate.js` runs twice, with and without Node's
// compile cache, so the cache's share of the gain is visible on its own.
const CLI = join(ROOT, "dist", "cli.js");
const GATE = join(ROOT, "dist", "gate.js");
const ENTRIES = [
  ["cli.js", CLI, {}],
  ...(existsSync(GATE)
    ? [
        ["gate.js -cache", GATE, { NODE_DISABLE_COMPILE_CACHE: "1" }],
        ["gate.js", GATE, {}],
      ]
    : []),
];

function percentile(sorted, p) {
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
}

function time(entry, gate, payload, cwd, env) {
  const start = performance.now();
  const r = spawnSync(process.execPath, [entry, gate], {
    cwd,
    env,
    input: JSON.stringify(payload),
    encoding: "utf-8",
  });
  const ms = performance.now() - start;
  if (r.status !== 0) throw new Error(`${entry} ${gate} exited ${r.status}: ${r.stderr}`);
  return ms;
}

/** All entries for one gate, interleaved run by run, so a change in machine load hits each alike. */
function bench(gate, payload) {
  const dir = mkdtempSync(join(tmpdir(), "kit-bench-gates-"));
  try {
    spawnSync("git", ["init", "-q", dir]);
    const base = {
      ...process.env,
      HOME: join(dir, ".home"),
      USERPROFILE: join(dir, ".home"),
      KIT_NO_UPDATE_CHECK: "1",
      KIT_AUDIT_ANCHOR: "0",
    };
    const samples = ENTRIES.map(() => []);
    for (let i = 0; i < WARMUP + RUNS; i++) {
      ENTRIES.forEach(([, entry, extra], e) => {
        const ms = time(entry, gate, payload, dir, { ...base, ...extra });
        if (i >= WARMUP) samples[e].push(ms);
      });
    }
    return ENTRIES.map(([name], e) => {
      const sorted = samples[e].sort((a, b) => a - b);
      return { gate, entry: name, median: percentile(sorted, 50), p95: percentile(sorted, 95) };
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const rows = GATES.flatMap(([gate, payload]) => bench(gate, payload));

if (args.includes("--json")) {
  console.log(
    JSON.stringify({ node: process.version, platform: process.platform, runs: RUNS, rows }),
  );
} else {
  console.log(
    `node ${process.version} ${process.platform}/${process.arch}, ${RUNS} runs after ${WARMUP} warm-up`,
  );
  console.log("gate          entry           median ms   p95 ms");
  for (const r of rows) {
    console.log(
      `${r.gate.padEnd(13)} ${r.entry.padEnd(15)} ${r.median.toFixed(1).padStart(9)} ${r.p95.toFixed(1).padStart(8)}`,
    );
  }
}
