import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { collectEnvDeclarations } from "./client-env-declarations.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("keeps the physical lines of repeated declarations without retaining values", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-client-env-declarations-"));
  t.after(() => rmTemp(root));
  writeFileSync(
    join(root, ".env"),
    "# @sensitive\nVITE_EXAMPLE_TOKEN=fixture value one\n\nVITE_EXAMPLE_TOKEN=fixture value two\n",
  );

  const declarations = await collectEnvDeclarations(root);
  assert.deepEqual(declarations.get("VITE_EXAMPLE_TOKEN"), {
    sources: [".env", ".env"],
    sensitive: true,
    positions: [2, 4].map((line) => ({
      status: "located",
      locations: [{ file: ".env", line, pattern: "client-exposed-secret-name" }],
    })),
  });
  assert.doesNotMatch(JSON.stringify([...declarations]), /fixture value/);
});
