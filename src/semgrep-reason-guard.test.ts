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

function processPresence(pid: number): "signalable" | "inaccessible" | "gone" {
  try {
    process.kill(pid, 0);
    return "signalable";
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException;
    if (code === "ESRCH") return "gone";
    // Darwin can return EPERM briefly as a killed process group disappears.
    if (code === "EPERM") return "inaccessible";
    throw error;
  }
}

function stopFixtureGroup(pid: number): void {
  if (processPresence(-pid) !== "signalable") return;
  try {
    process.kill(-pid, "SIGKILL");
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException;
    if (code !== "ESRCH" && code !== "EPERM") throw error;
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

it(
  "stops the scanner and its descendant when the reason worker is killed",
  { skip: onlyMac, timeout: 10_000 },
  async (t) => {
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
    t.after(async () => {
      try {
        if (caller.exitCode === null && caller.signalCode === null) {
          caller.kill("SIGKILL");
          await exited;
        }
        if (scanner !== undefined) stopFixtureGroup(scanner);
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    });

    const signal = AbortSignal.timeout(5_000);
    const observed: unknown = JSON.parse(await readyFile(marker, signal));
    assert.ok(Array.isArray(observed) && observed.length === 3);
    const [leader, descendant, guardian] = observed;
    assert.ok([leader, descendant, guardian].every((pid) => Number.isSafeInteger(pid) && pid > 1));
    scanner = leader;
    const targets = [-leader, descendant, guardian];
    assert.ok(targets.every((pid) => processPresence(pid) !== "gone"));
    assert.ok(caller.kill("SIGKILL"));
    assert.deepEqual(await exited, [null, "SIGKILL"]);
    while (targets.some((pid) => processPresence(pid) !== "gone")) {
      await pause(20, undefined, { signal });
    }
    scanner = undefined;
  },
);
