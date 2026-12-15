import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { it } from "node:test";
import { fileURLToPath } from "node:url";

it("refuses an invalid request without exporting a witness or diagnostic input", () => {
  const worker = fileURLToPath(new URL("./semgrep-reason-worker.js", import.meta.url));
  assert.throws(
    () =>
      execFileSync(process.execPath, [worker, '{"unexpected":"fixture identifier"}'], {
        encoding: "utf8",
        stdio: "pipe",
      }),
    (error: Error & { stdout?: string; stderr?: string; status?: number }) =>
      error.status === 1 && error.stdout === "" && !error.stderr?.includes("fixture identifier"),
  );
});
