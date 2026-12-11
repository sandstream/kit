import { rmSync } from "node:fs";

const retryDelay = 100;
const sleepCell = new Int32Array(new SharedArrayBuffer(4));

/**
 * Error codes Windows reports while a just-exited child, antivirus or the indexer still holds a
 * file or directory: EBUSY on rmdir, EPERM or EACCES on unlink, ENOTEMPTY when a file was
 * released but not yet gone. They clear within seconds, so they are retried until the deadline.
 * Every other code, and every code on other platforms, is a real failure.
 */
const TRANSIENT_WINDOWS_RM_CODES = new Set(["EBUSY", "EPERM", "EACCES", "ENOTEMPTY"]);

/** Whether rmTemp retries a removal that failed with `code` on `platform`. */
export function retriesRmError(platform: NodeJS.Platform, code: string | undefined): boolean {
  return platform === "win32" && code !== undefined && TRANSIENT_WINDOWS_RM_CODES.has(code);
}

/** Remove a test directory even if Windows briefly holds it open after a child exits. */
export function rmTemp(path: string): void {
  const deadline = performance.now() + 20_000;
  for (;;) {
    try {
      rmSync(path, { recursive: true, force: true, maxRetries: 20, retryDelay });
      return;
    } catch (error) {
      // Node retries some of these itself, but not every one, and not on its first rmdir.
      const code = (error as NodeJS.ErrnoException).code;
      if (!retriesRmError(process.platform, code) || performance.now() >= deadline) throw error;
      Atomics.wait(sleepCell, 0, 0, retryDelay);
    }
  }
}
