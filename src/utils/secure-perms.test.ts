import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  privateDirIsControlled,
  privateFileIsControlled,
  secureDir,
  secureDirStrict,
  secureFile,
  secureFileStrict,
  secureFileStrictAsync,
} from "./secure-perms.js";

// POSIX behavior is directly assertable (mode bits). The Windows .NET ACL helper is
// exercised natively on windows-latest (#43), and the persistent worker protocol is
// exercised on POSIX below against a line-protocol stub.
const posix = process.platform !== "win32";

function writePowerShellServerStub(root: string, logFile: string): void {
  const psDir = join(root, "Windows", "System32", "WindowsPowerShell", "v1.0");
  mkdirSync(psDir, { recursive: true });
  const psStub = join(psDir, "powershell.exe");
  const stubSource = [
    `#!${process.execPath}`,
    `const fs = require("node:fs");`,
    `const readline = require("node:readline");`,
    `if (process.env.KIT_PRIVATE_ACL_SERVER !== "1") process.exit(9);`,
    `const logFile = ${JSON.stringify(logFile)};`,
    `const secured = new Set();`,
    `const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });`,
    `rl.on("line", (line) => {`,
    `  if (!line) return;`,
    `  const [id, kind, rep, b64] = line.split("\\t");`,
    `  const target = Buffer.from(b64, "base64").toString("utf8");`,
    `  fs.appendFileSync(logFile, JSON.stringify({ pid: process.pid, cwd: process.cwd(), kind, repair: rep === "1", target }) + "\\n");`,
    `  if (target.endsWith("crash.key")) process.exit(1);`,
    `  if (target.endsWith("denied.key")) {`,
    `    const msg = Buffer.from("Access is denied", "utf8").toString("base64");`,
    `    process.stdout.write(id + "\\tERR\\t" + msg + "\\n");`,
    `    return;`,
    `  }`,
    `  if (rep === "1") secured.add(target);`,
    `  process.stdout.write(id + "\\t" + (secured.has(target) ? "PRIVATE" : "NOT_PRIVATE") + "\\n");`,
    `});`,
  ].join("\n");
  writeFileSync(psStub, stubSource, { mode: 0o700 });
  chmodSync(psStub, 0o700);
}

function buildWorkerDriverScript(moduleUrl: string, root: string): string {
  return [
    `import assert from "node:assert/strict";`,
    `import { mkdirSync, rmSync } from "node:fs";`,
    `import { join } from "node:path";`,
    `const perms = await import(${JSON.stringify(moduleUrl)});`,
    `const root = ${JSON.stringify(root)};`,
    `const transientCwd = join(root, "transient-cwd");`,
    `mkdirSync(transientCwd);`,
    `process.chdir(transientCwd);`,
    `const platform = Object.getOwnPropertyDescriptor(process, "platform");`,
    `Object.defineProperty(process, "platform", { ...platform, value: "win32" });`,
    `const unicodeFile = join(root, "Sandström-nyckel.db");`,
    `const dirPath = join(root, "vault-dir");`,
    `assert.equal(perms.privateFileIsControlled(unicodeFile), false);`,
    `process.chdir(root);`,
    `rmSync(transientCwd, { recursive: true });`,
    `perms.secureFileStrict(unicodeFile);`,
    `assert.equal(perms.privateFileIsControlled(unicodeFile), true);`,
    `assert.equal(perms.privateDirIsControlled(dirPath), false);`,
    `perms.secureDirStrict(dirPath);`,
    `assert.equal(perms.privateDirIsControlled(dirPath), true);`,
    `await Promise.all([`,
    `  perms.secureFileStrictAsync(join(root, "a.key")),`,
    `  perms.secureFileStrictAsync(join(root, "b.key")),`,
    `  perms.secureFileStrictAsync(join(root, "c.key")),`,
    `]);`,
    `assert.equal(perms.privateFileIsControlled(join(root, "b.key")), true);`,
    `assert.throws(() => perms.secureFileStrict(join(root, "denied.key")), /Access is denied/);`,
    `await assert.rejects(perms.secureFileStrictAsync(join(root, "denied.key")), /Access is denied/);`,
    `assert.throws(() => perms.secureFileStrict(join(root, "crash.key")), /Cannot establish owner-only Windows ACL/);`,
    `perms.secureFileStrict(join(root, "recovered.key"));`,
    `assert.equal(perms.privateFileIsControlled(join(root, "recovered.key")), true);`,
  ].join("\n");
}

it("Windows ACL helper uses framework APIs without PowerShell security modules", () => {
  const script = readFileSync(
    new URL("../../scripts/windows-private-acl.ps1", import.meta.url),
    "utf8",
  );
  assert.match(script, /\[System\.IO\.File\]::SetAccessControl/);
  assert.match(script, /\[System\.IO\.Directory\]::SetAccessControl/);
  assert.match(script, /KIT_PRIVATE_ACL_SERVER/);
  assert.doesNotMatch(script, /\b(?:Get|Set)-Acl\b/);
});

describe("secure-perms (POSIX mode bits)", { skip: !posix }, () => {
  it("secureFile restricts a file to 0o600", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-sec-"));
    try {
      const f = join(dir, "secret");
      writeFileSync(f, "x", { mode: 0o644 });
      secureFile(f);
      assert.equal(statSync(f).mode & 0o777, 0o600);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("secureDir restricts a dir to 0o700", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-sec-"));
    try {
      const sub = join(dir, "store");
      mkdirSync(sub, { mode: 0o755 });
      secureDir(sub);
      assert.equal(statSync(sub).mode & 0o777, 0o700);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("secure-perms persistent Windows ACL worker protocol", { skip: !posix }, () => {
  it("reuses one server PID across sync and async calls, recovers from crashes, and exits cleanly", (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-win-acl-worker-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const logFile = join(root, "calls.jsonl");
    writePowerShellServerStub(root, logFile);
    const driver = buildWorkerDriverScript(
      new URL("./secure-perms.js", import.meta.url).href,
      root,
    );

    const run = spawnSync(
      process.execPath,
      ["--v8-pool-size=4", "--stack-trace-limit=10", "--input-type=module", "-e", driver],
      {
        env: { ...process.env, SystemRoot: join(root, "Windows"), KIT_WINDOWS_ACL_WORKER: "1" },
        encoding: "utf8",
        timeout: 15_000,
      },
    );
    assert.equal(run.status, 0, run.stderr || run.error?.message || run.stdout);

    const expectedCwd = realpathSync(join(root, "Windows"));
    const rows = readFileSync(logFile, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as { pid: number; cwd: string; target: string });
    for (const row of rows) assert.equal(realpathSync(row.cwd), expectedCwd);
    const crashIdx = rows.findIndex((r) => r.target.endsWith("crash.key"));
    assert.ok(crashIdx > 0, "expected calls before crash.key");
    const preCrashPids = new Set(rows.slice(0, crashIdx + 1).map((r) => r.pid));
    const postCrashPids = new Set(rows.slice(crashIdx + 1).map((r) => r.pid));
    assert.equal(preCrashPids.size, 1, "all pre-crash sync and async calls must reuse one PID");
    assert.equal(postCrashPids.size, 1, "post-crash calls must reuse one replacement PID");
    assert.notEqual([...preCrashPids][0], [...postCrashPids][0], "crash must respawn server");
  });
});

describe("secure-perms native Windows persistent worker", { skip: posix }, () => {
  it("establishes and verifies owner-only ACLs across sync, async and Unicode paths", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-sec-win-"));
    try {
      const sub = join(dir, "vault-dir");
      mkdirSync(sub);
      secureDirStrict(sub);
      assert.equal(privateDirIsControlled(sub), true);

      const f1 = join(sub, "Sandström-1.key");
      const f2 = join(sub, "anchor-2.key");
      writeFileSync(f1, "a");
      writeFileSync(f2, "b");
      secureFileStrict(f1);
      await secureFileStrictAsync(f2);
      assert.equal(privateFileIsControlled(f1), true);
      assert.equal(privateFileIsControlled(f2), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
