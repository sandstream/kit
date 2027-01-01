/**
 * Phase 3 of docs/plans/2026-11-26-fast-gate-startup-plan.md: ship what is tested.
 *
 * Packs this repo with `npm pack`, installs the tarball into a temp prefix, and runs allow/deny
 * payloads for every PreToolUse gate through BOTH the installed `dist/cli.js` and the slim
 * `dist/gate.js` entry (the entry hooks wire to). Also verifies fail-closed (exit 2) when the
 * installed slim entry cannot load `dist/gate-run.js`.
 */
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export const CASES = [
  {
    name: "gate-bash allow ls",
    gate: "gate-bash",
    expect: 0,
    payload: { tool_name: "Bash", tool_input: { command: "ls -la src" }, session_id: "pack" },
  },
  {
    name: "gate-bash deny force push",
    gate: "gate-bash",
    expect: 2,
    payload: {
      tool_name: "Bash",
      tool_input: { command: "git push --force origin main" },
      session_id: "pack",
    },
  },
  {
    name: "gate-env allow normal write",
    gate: "gate-env",
    expect: 0,
    payload: {
      tool_name: "Write",
      tool_input: { file_path: "src/a.ts", content: "export const a = 1;\n" },
      session_id: "pack",
    },
  },
  {
    name: "gate-env deny secret in .env",
    gate: "gate-env",
    expect: 2,
    payload: {
      tool_name: "Write",
      tool_input: {
        file_path: ".env",
        content: `OPENAI_API_KEY=${["sk", "proj", "1234567890abcdef123456"].join("-")}\n`,
      },
      session_id: "pack",
    },
  },
  {
    name: "gate-egress allow ls",
    gate: "gate-egress",
    expect: 0,
    payload: { tool_name: "Bash", tool_input: { command: "ls -la src" }, session_id: "pack" },
  },
  {
    name: "gate-fs allow read",
    gate: "gate-fs",
    expect: 0,
    payload: { tool_name: "Read", tool_input: { file_path: "src/a.ts" }, session_id: "pack" },
  },
  {
    name: "gate-fs deny unscoped write",
    gate: "gate-fs",
    expect: 2,
    payload: {
      tool_name: "Write",
      tool_input: { file_path: "src/a.ts", content: "x\n" },
      session_id: "pack",
    },
  },
  {
    name: "gate-limits allow read",
    gate: "gate-limits",
    expect: 0,
    payload: { tool_name: "Read", tool_input: {}, session_id: "pack" },
  },
];

function npmBin() {
  return process.platform === "win32" ? "npm.cmd" : "npm";
}

function packAndInstall(tmp) {
  const pack = spawnSync(npmBin(), ["pack", "--pack-destination", tmp], {
    cwd: ROOT,
    encoding: "utf-8",
    shell: process.platform === "win32",
  });
  if (pack.status !== 0) {
    throw new Error(`npm pack failed (${pack.status}): ${pack.stderr || pack.stdout}`);
  }
  const tgz = readdirSync(tmp).find((f) => f.endsWith(".tgz"));
  if (!tgz) throw new Error("npm pack produced no .tgz file");
  const prefix = join(tmp, "prefix");
  const install = spawnSync(
    npmBin(),
    ["install", "--prefix", prefix, "--no-audit", "--no-fund", "--ignore-scripts", join(tmp, tgz)],
    { cwd: tmp, encoding: "utf-8", shell: process.platform === "win32" },
  );
  if (install.status !== 0) {
    throw new Error(`npm install failed (${install.status}): ${install.stderr || install.stdout}`);
  }
  return join(prefix, "node_modules", "sandstream-kit");
}

function runCase(entry, c, cwd, env) {
  const r = spawnSync(process.execPath, [entry, c.gate], {
    cwd,
    env,
    input: JSON.stringify(c.payload),
    encoding: "utf-8",
    timeout: 30_000,
  });
  if (r.status !== c.expect) {
    throw new Error(
      `${c.name} via ${entry}: expected exit ${c.expect}, got ${r.status}\nstderr: ${r.stderr}\nstdout: ${r.stdout}`,
    );
  }
}

function verifyFailClosed(pkgDir, cwd, env, tmp) {
  const broken = join(tmp, "broken-pkg");
  cpSync(pkgDir, broken, { recursive: true });
  writeFileSync(join(broken, "dist", "gate-run.js"), "throw new Error('simulated load fault');\n");
  const r = spawnSync(process.execPath, [join(broken, "dist", "gate.js"), "gate-bash"], {
    cwd,
    env,
    input: JSON.stringify(CASES[0].payload),
    encoding: "utf-8",
    timeout: 30_000,
  });
  if (r.status !== 2) {
    throw new Error(
      `fail-closed broken gate.js: expected exit 2, got ${r.status}\nstderr: ${r.stderr}\nstdout: ${r.stdout}`,
    );
  }
}

function main() {
  const tmp = mkdtempSync(join(tmpdir(), "kit-packed-gates-"));
  try {
    const pkgDir = packAndInstall(tmp);
    const repo = join(tmp, "repo");
    spawnSync("git", ["init", "-q", repo]);
    const env = {
      ...process.env,
      HOME: join(tmp, "home"),
      USERPROFILE: join(tmp, "home"),
      KIT_NO_UPDATE_CHECK: "1",
      KIT_AUDIT_ANCHOR: "0",
      KIT_HIDE_HOOK_SKIP_BANNER: "1",
      KIT_NON_INTERACTIVE: "1",
    };
    const entries = [join(pkgDir, "dist", "cli.js"), join(pkgDir, "dist", "gate.js")];
    for (const entry of entries) {
      for (const c of CASES) runCase(entry, c, repo, env);
    }
    verifyFailClosed(pkgDir, repo, env, tmp);
    console.log(
      `packed-gates: ${CASES.length * entries.length + 1}/${CASES.length * entries.length + 1} passed (cli.js + gate.js + fail-closed)`,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
