import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import { guardSemgrepScanner } from "./semgrep-reason-guard.js";

const onlyMac = process.platform === "darwin" ? false : "The reason guardian runs on macOS.";

function exists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ESRCH") return false;
    throw error;
  }
}

async function readyFile(file: string, signal: AbortSignal): Promise<string> {
  for (;;) {
    try {
      return await readFile(file, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      await pause(20, undefined, { signal });
    }
  }
}

const guardianFixture = [
  'import { spawn } from "node:child_process";',
  "const [module, parent, scanner, marker] = process.argv.slice(1);",
  "const { guardSemgrepScanner } = await import(module);",
  "const result = await guardSemgrepScanner(Number(parent), () =>",
  '  spawn(process.execPath, ["--input-type=module", "-e", scanner, marker], {',
  '    detached: true, stdio: ["ignore", "pipe", "pipe"],',
  "  }),",
  ");",
  "if (result) process.stdout.write(result);",
  "else process.exitCode = 1;",
].join("\n");

const callerFixture = [
  'import { spawn } from "node:child_process";',
  "const [module, guardian, scanner, marker] = process.argv.slice(1);",
  'spawn(process.execPath, ["--input-type=module", "-e", guardian, module,',
  '  String(process.pid), scanner, marker], { stdio: "ignore" });',
  "setTimeout(() => {}, 15_000);",
].join("\n");

const scannerFixture = [
  'import { spawn } from "node:child_process";',
  'import { renameSync, writeFileSync } from "node:fs";',
  'const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"],',
  '  { stdio: ["ignore", "inherit", "inherit"] });',
  'child.once("spawn", () => {',
  "  const marker = process.argv[1];",
  '  writeFileSync(marker + ".tmp", JSON.stringify([process.pid, child.pid, process.ppid]));',
  '  renameSync(marker + ".tmp", marker);',
  "});",
].join("\n");

it("keeps only successful scanner stdout", { skip: onlyMac }, async () => {
  const run = (script: string) =>
    guardSemgrepScanner(process.ppid, () =>
      spawn(process.execPath, ["-e", script], {
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      }),
    );
  assert.equal((await run("process.stdout.write('fixture output')"))?.toString(), "fixture output");
  assert.equal(await run("process.stderr.write('fixture diagnostic')"), undefined);
  assert.equal(await run("process.exit(4)"), undefined);
  assert.equal(await run("process.stdout.write(Buffer.alloc(8 * 1024 * 1024 + 1))"), undefined);
  assert.equal(await guardSemgrepScanner(0, () => assert.fail("unexpected child")), undefined);
});

it("cleans up the scanner when observing its output fails", { skip: onlyMac }, async () => {
  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 10000)"], {
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const pid = child.pid;
  const exited = once(child, "exit");
  const fixture = new Error("Unable to observe fixture output");
  child.stdout.on = () => {
    throw fixture;
  };
  try {
    assert.ok(pid);
    await assert.rejects(
      guardSemgrepScanner(process.ppid, () => child),
      fixture,
    );
    assert.deepEqual(await exited, [null, "SIGKILL"]);
    assert.equal(exists(-pid), false);
  } finally {
    if (pid && exists(-pid)) {
      process.kill(-pid, "SIGKILL");
      await exited;
    }
  }
});

it(
  "stops the scanner and its descendant when the reason worker is killed",
  { skip: onlyMac, timeout: 10_000 },
  async () => {
    const root = await mkdtemp(join(tmpdir(), "kit-semgrep-guard-test-"));
    const marker = join(root, "ready");
    const module = new URL("./semgrep-reason-guard.js", import.meta.url).href;
    const caller = spawn(
      process.execPath,
      ["--input-type=module", "-e", callerFixture, module, guardianFixture, scannerFixture, marker],
      { stdio: "ignore" },
    );
    const exited = once(caller, "exit");
    let scanner: number | undefined;
    try {
      const signal = AbortSignal.timeout(5_000);
      const observed: unknown = JSON.parse(await readyFile(marker, signal));
      assert.ok(Array.isArray(observed) && observed.length === 3);
      const [leader, descendant, guardian] = observed;
      assert.ok(
        [leader, descendant, guardian].every((pid) => Number.isSafeInteger(pid) && pid > 1),
      );
      scanner = leader;
      assert.ok(exists(-leader) && exists(descendant) && exists(guardian));
      assert.ok(caller.kill("SIGKILL"));
      assert.deepEqual(await exited, [null, "SIGKILL"]);
      while (exists(-leader) || exists(descendant) || exists(guardian))
        await pause(20, undefined, { signal });
    } finally {
      if (caller.exitCode === null && caller.signalCode === null) {
        caller.kill("SIGKILL");
        await exited;
      }
      if (scanner && exists(-scanner)) process.kill(-scanner, "SIGKILL");
      await rm(root, { recursive: true, force: true });
    }
  },
);
