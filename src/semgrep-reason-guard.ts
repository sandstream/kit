import { spawn, type ChildProcessByStdio } from "node:child_process";
import { once } from "node:events";
import type { Readable } from "node:stream";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const scannerLimitMs = 25_000;
const cleanupLimitMs = 1_500;
const outputLimit = 8 * 1024 * 1024;
type ScannerChild = ChildProcessByStdio<null, Readable, Readable>;

function signalGroup(pid: number, signal: NodeJS.Signals | 0): "sent" | "gone" | "failed" {
  try {
    process.kill(-pid, signal);
    return "sent";
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ESRCH" ? "gone" : "failed";
  }
}

async function stopGroup(pid: number, closed: () => boolean): Promise<boolean> {
  if (signalGroup(pid, "SIGKILL") === "failed") return false;
  const deadline = performance.now() + cleanupLimitMs;
  while (performance.now() < deadline) {
    if (closed() && signalGroup(pid, 0) === "gone") return true;
    await pause(10);
  }
  return false;
}

function observeScanner(child: ScannerChild, cancel: () => void) {
  const exited = new Promise<number | null>((resolve) => {
    child.once("error", () => resolve(null));
    child.once("exit", resolve);
  });
  const stdout: Buffer[] = [];
  const stderr: Buffer[] = [];
  let bytes = 0;
  const collect = (target: Buffer[]) => (data: Buffer) => {
    bytes += data.length;
    if (bytes > outputLimit) cancel();
    else target.push(data);
  };
  child.stdout.on("data", collect(stdout));
  child.stderr.on("data", collect(stderr));
  child.stdout.on("error", cancel);
  child.stderr.on("error", cancel);
  return {
    exited,
    stdout: () => Buffer.concat(stdout),
    failed: () => Buffer.concat(stderr).toString("utf8").trim().length > 0,
  };
}

function watchParent(parent: number, cancel: () => void): () => void {
  const watch = setInterval(() => {
    if (process.ppid !== parent) cancel();
  }, 25);
  const timeout = setTimeout(cancel, scannerLimitMs);
  process.on("SIGTERM", cancel);
  process.on("SIGINT", cancel);
  return () => {
    clearInterval(watch);
    clearTimeout(timeout);
    process.off("SIGTERM", cancel);
    process.off("SIGINT", cancel);
  };
}

/** Own the detached scanner group even after the reason worker stops. */
export async function guardSemgrepScanner(
  parent: number,
  start: () => ScannerChild,
): Promise<Buffer | undefined> {
  if (!Number.isSafeInteger(parent) || parent < 2 || process.ppid !== parent) return undefined;
  const stop = new AbortController();
  const interrupted = once(stop.signal, "abort").then(() => null);
  const cancel = () => stop.abort();
  const unwatch = watchParent(parent, cancel);
  try {
    const child = start();
    let closed = false;
    let clean = false;
    let scan: ReturnType<typeof observeScanner>;
    let code: number | null;
    try {
      child.once("close", () => {
        closed = true;
      });
      scan = observeScanner(child, cancel);
      code = await Promise.race([scan.exited, interrupted]);
    } finally {
      try {
        clean = child.pid !== undefined && (await stopGroup(child.pid, () => closed));
      } finally {
        child.stdout.destroy();
        child.stderr.destroy();
        child.unref();
      }
    }
    if (code === 0 && clean && !stop.signal.aborted && process.ppid === parent && !scan.failed())
      return scan.stdout();
  } finally {
    unwatch();
  }
  return undefined;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [parent, ...args] = process.argv.slice(2);
  try {
    const result = await guardSemgrepScanner(Number(parent), () =>
      spawn("/usr/bin/sandbox-exec", args, {
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      }),
    );
    if (result) process.stdout.write(result);
    else process.exitCode = 1;
  } catch {
    process.exitCode = 1;
  }
}
