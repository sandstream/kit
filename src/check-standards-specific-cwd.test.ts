/**
 * The specific linters run in the project they measure, not in kit's own working directory.
 *
 * `checkStandardsSpecific({ cwd })` resolved each linter from `<cwd>/node_modules/.bin` but ran
 * it in `process.cwd()`. Measured on a TypeScript fixture with two strict-mode errors (kit-research
 * review-loop-scope-creep-vs-kit, follow-up 2026-12-14): called from the fixture, `tsc --noEmit`
 * gave "2 new finding(s)"; called with the same `cwd` from another directory, "pass, no
 * findings". `kit_review` over MCP passes a project's `cwd` this way.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { checkStandardsSpecific } from "./check-standards-specific.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// The fixture linter is a script with a `#!node` line. Windows starts neither that nor the
// `.cmd` shim npm writes through `execFile` without a shell, so the fixture cannot run there.
const posixOnly =
  process.platform === "win32" ? "a #! fixture linter does not start on Windows" : false;

/** A project whose local `tsc` reports one error naming the directory it ran in. */
function projectWithMarkerTsc(): string {
  const project = realpathSync(mkdtempSync(join(tmpdir(), "kit-specific-cwd-")));
  const bin = join(project, "node_modules", ".bin");
  mkdirSync(bin, { recursive: true });
  const script = `#!${process.execPath}\nconsole.log("a.ts(1,1): error TS9999: ran in " + require("node:fs").realpathSync(process.cwd()));\nprocess.exit(2);\n`;
  writeFileSync(join(bin, "tsc"), script, { mode: 0o755 });
  return project;
}

describe("specific linters run in the project's directory", () => {
  it("runs tsc in the cwd it was given, not in kit's own", { skip: posixOnly }, async () => {
    const project = projectWithMarkerTsc();
    try {
      assert.notEqual(realpathSync(process.cwd()), project, "sanity: the test runs elsewhere");
      const rows = await checkStandardsSpecific({
        cwd: project,
        language: "typescript",
        enabled: { eslint: false },
      });
      const tsc = rows.find((row) => row.name === "typescript: tsc --noEmit");
      assert.equal(tsc?.status, "warn", JSON.stringify(rows));
      assert.ok(tsc?.files?.[0]?.endsWith(`ran in ${project}`), JSON.stringify(tsc?.files));
    } finally {
      rmTemp(project);
    }
  });
});
