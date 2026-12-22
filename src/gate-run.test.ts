/**
 * Gate parity, on the built artifacts: every payload goes through `dist/cli.js <gate>` and through
 * the slim `dist/gate.js <gate>`, in the same directory with the same HOME and environment, and
 * the two must give byte-identical stdout, stderr and exit code. The one normalisation is Node's
 * process id in a runtime warning (`(node:1234)`), which differs between any two processes.
 *
 * Each gate gets an allowed call, a refused call and a malformed payload; on top come the
 * stdout-JSON harness formats, an invalid `.kit.toml`, an unknown flag, `kit panic --stop` and
 * read-only mode. The expected exit code is asserted too, so the two entries cannot agree on a
 * broken answer. Plan: docs/plans/2026-11-26-fast-gate-startup-plan.md (Rules: differential test).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";

const DIST = dirname(fileURLToPath(import.meta.url));

interface Case {
  name: string;
  /** Raw stdin; an object is sent as JSON. */
  payload: unknown;
  status: number;
  args?: string[];
  env?: Record<string, string>;
  files?: Record<string, string>;
}

const bash = (command: string) => ({ tool_name: "Bash", tool_input: { command }, session_id: "p" });
const write = (file_path: string, content: string) => ({
  tool_name: "Write",
  tool_input: { file_path, content },
  session_id: "p",
});
const INSTALL = bash("npm --frobnicate thing install gate-fixture");
const SECRET = write(".env", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"); // AWS's documented example
const MALFORMED = "{not json";
const STOP = { ".home/.kit/stop": JSON.stringify({ since: "2026-12-04T00:00:00Z", reason: "t" }) };

const CASES: Record<string, Case[]> = {
  "gate-bash": [
    { name: "allow", payload: bash("ls -la src"), status: 0 },
    { name: "deny", payload: INSTALL, status: 2 },
    { name: "malformed", payload: MALFORMED, status: 2 },
    { name: "empty stdin", payload: "", status: 2 },
    { name: "empty object", payload: {}, status: 2 },
    {
      name: "no-tool event",
      payload: { session_id: "p", hook_event_name: "Notification" },
      status: 0,
    },
    { name: "deny, cline", payload: INSTALL, status: 0, args: ["--format", "cline"] },
    { name: "deny, gemini", payload: INSTALL, status: 2, args: ["--format=gemini"] },
    { name: "deny, antigravity", payload: INSTALL, status: 0, args: ["--format", "antigravity"] },
    {
      name: "panic --stop, antigravity",
      payload: bash("ls"),
      status: 0,
      args: ["--format", "antigravity"],
      files: STOP,
    },
    { name: "allow, cursor", payload: bash("ls"), status: 0, args: ["--format", "cursor"] },
    { name: "unknown flag", payload: bash("ls"), status: 2, args: ["--bogus"] },
    { name: "invalid .kit.toml", payload: bash("ls"), status: 2, files: { ".kit.toml": "[[[" } },
    { name: "panic --stop", payload: bash("ls"), status: 2, files: STOP },
  ],
  "gate-env": [
    { name: "allow", payload: write("src/a.ts", "export const a = 1;\n"), status: 0 },
    { name: "deny", payload: SECRET, status: 2 },
    { name: "malformed", payload: MALFORMED, status: 2 },
    { name: "deny, cline", payload: SECRET, status: 0, args: ["--format", "cline"] },
    { name: "read-only env", payload: SECRET, status: 2, env: { KIT_READ_ONLY: "1" } },
  ],
  "gate-egress": [
    { name: "allow", payload: bash("ls -la"), status: 0 },
    { name: "deny", payload: bash("curl https://example.invalid/x"), status: 2 },
    { name: "malformed", payload: MALFORMED, status: 2 },
    { name: "empty stdin", payload: "", status: 0 },
    { name: "panic --stop", payload: bash("ls"), status: 2, files: STOP },
  ],
  "gate-fs": [
    { name: "allow", payload: { tool_name: "Read", tool_input: { file_path: "a" } }, status: 0 },
    { name: "deny", payload: write("src/a.ts", "x\n"), status: 2 },
    { name: "malformed", payload: MALFORMED, status: 2 },
  ],
  "gate-mcp": [
    { name: "allow", payload: { tool_name: "mcp__s__t", tool_input: { q: "x" } }, status: 0 },
    { name: "deny", payload: { tool_name: "mcp__h__merge_pull_request" }, status: 2 },
    { name: "malformed", payload: MALFORMED, status: 2 },
    { name: "empty stdin", payload: "", status: 2 },
    {
      name: "panic --stop",
      payload: { tool_name: "mcp__s__t", tool_input: {} },
      status: 2,
      files: STOP,
    },
  ],
  "gate-limits": [
    { name: "allow", payload: { tool_name: "Read", tool_input: {}, session_id: "p" }, status: 0 },
    {
      name: "deny",
      payload: { tool_name: "Read", tool_input: {}, session_id: "p" },
      status: 2,
      files: { ".kit.toml": "[governance.agent]\nmax_tool_calls_per_session = 0\n" },
    },
    { name: "malformed", payload: MALFORMED, status: 2 },
  ],
};

/** Empty `dir` and lay out the case's files, so each entry starts from the same state. */
function reset(dir: string, files: Record<string, string>): void {
  for (const name of readdirSync(dir)) rmTemp(join(dir, name));
  spawnSync("git", ["init", "-q", dir]);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
}

function run(entry: string, gate: string, c: Case, dir: string) {
  reset(dir, c.files ?? {});
  const r = spawnSync(process.execPath, [join(DIST, entry), gate, ...(c.args ?? [])], {
    cwd: dir,
    input: typeof c.payload === "string" ? c.payload : JSON.stringify(c.payload),
    encoding: "utf-8",
    env: {
      ...process.env,
      HOME: join(dir, ".home"),
      USERPROFILE: join(dir, ".home"),
      KIT_NO_UPDATE_CHECK: "1",
      KIT_AUDIT_ANCHOR: "0",
      ...c.env,
    },
    timeout: 60_000,
  });
  const pid = (s: string) => s.replace(/\(node:\d+\)/g, "(node:PID)");
  return { status: r.status, stdout: pid(r.stdout), stderr: pid(r.stderr) };
}

for (const [gate, cases] of Object.entries(CASES)) {
  describe(`${gate}: dist/gate.js answers exactly as dist/cli.js`, () => {
    for (const c of cases) {
      it(c.name, (t) => {
        const dir = mkdtempSync(join(tmpdir(), "kit-gate-parity-"));
        t.after(() => rmTemp(dir));
        const cli = run("cli.js", gate, c, dir);
        const slim = run("gate.js", gate, c, dir);
        assert.equal(cli.status, c.status, `cli.js exit ${cli.status}: ${cli.stderr}`);
        assert.deepEqual(slim, cli);
      });
    }
  });
}

describe("dist/gate.js hands everything but a gate call to the full CLI", () => {
  it("help and another verb answer as cli.js does", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gate-parity-"));
    t.after(() => rmTemp(dir));
    for (const args of [["gate-bash", "--help"], ["version"]]) {
      const [verb, ...rest] = args;
      const c: Case = { name: verb, payload: "", status: 0, args: rest };
      const cli = run("cli.js", verb, c, dir);
      assert.equal(cli.status, 0, cli.stderr);
      assert.deepEqual(run("gate.js", verb, c, dir), cli);
    }
  });
});
