import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { flagValidationCoverage } from "./self-audit-docs.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Equal flag sets are insufficient: regeneration must also preserve the file format.
it("flag regeneration emits exactly both committed files", async () => {
  const mod = (await import(
    pathToFileURL(join(REPO_ROOT, "scripts", "derive-command-flags.mjs")).href
  )) as {
    deriveFlagSurface: (depth?: number) => {
      surface: Record<string, string[]>;
      bareFlags: Record<string, string[]>;
    };
    emit: (
      surface: Record<string, string[]>,
      bareFlags: Record<string, string[]>,
    ) => Record<"flag-surface.ts" | "flag-surface-n-to-z.ts", string>;
  };
  const { surface, bareFlags } = mod.deriveFlagSurface();
  const files = mod.emit(surface, bareFlags);
  for (const filename of ["flag-surface.ts", "flag-surface-n-to-z.ts"] as const) {
    assertGeneratedFile(filename, files[filename]);
  }
});

function assertGeneratedFile(filename: string, generated: string): void {
  const committed = readFileSync(join(REPO_ROOT, "src", filename), "utf-8");
  if (generated !== committed) {
    const g = generated.split("\n");
    const c = committed.split("\n");
    const firstDifference = g.findIndex((line, idx) => line !== c[idx]);
    const i = firstDifference < 0 ? g.length : firstDifference;
    assert.fail(
      `${filename} line ${i + 1} differs. Run \`node scripts/derive-command-flags.mjs --emit\`.\n` +
        `  generated: ${JSON.stringify(g[i])}\n  committed: ${JSON.stringify(c[i])}`,
    );
  }
}

it("the flag self-audit trusts a secondary table only when the primary includes it", (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-flag-coverage-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const src = join(root, "src");
  mkdirSync(src);
  writeFileSync(
    join(src, "cli.ts"),
    "const COMMAND_REGISTRY = { status: { handler: cmdStatus } };\n",
  );
  const primary = join(src, "flag-surface.ts");
  writeFileSync(primary, "export const COMMAND_FLAGS = {};\n");
  writeFileSync(
    join(src, "flag-surface-n-to-z.ts"),
    'export const COMMAND_FLAGS_N_TO_Z = {\n  status: ["--json"],\n};\n',
  );
  assert.deepEqual(flagValidationCoverage(root), { validating: [], missing: ["status"] });
  writeFileSync(
    primary,
    [
      'import { COMMAND_FLAGS_N_TO_Z } from "./flag-surface-n-to-z.js";',
      "export const COMMAND_FLAGS = {",
      "  ...COMMAND_FLAGS_N_TO_Z,",
      "};",
      "",
    ].join("\n"),
  );
  assert.deepEqual(flagValidationCoverage(root), { validating: ["status"], missing: [] });
});
