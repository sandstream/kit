import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { cmdSecurityRedactHar } from "./security-redact-har.js";

describe("cmdSecurityRedactHar", () => {
  it("redacts a HAR file to --out without modifying the input", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-har-cmd-"));
    t.after(() => rmTemp(dir));
    const input = join(dir, "capture.har");
    const output = join(dir, "clean.har");
    writeFileSync(
      input,
      JSON.stringify({
        log: {
          version: "1.2",
          entries: [
            {
              request: {
                url: "https://example.com/api",
                headers: [{ name: "Authorization", value: "Bearer top_secret_value_123456" }],
              },
              response: { headers: [] },
            },
          ],
        },
      }),
    );

    const ok = cmdSecurityRedactHar([
      "node",
      "kit",
      "security",
      "redact-har",
      input,
      "--out",
      output,
    ]);
    assert.equal(ok, true);
    const cleaned = readFileSync(output, "utf8");
    assert.ok(!cleaned.includes("top_secret_value_123456"));
    assert.ok(cleaned.includes("[REDACTED]"));
  });

  it("returns false when no file path is provided", () => {
    assert.equal(cmdSecurityRedactHar(["node", "kit", "security", "redact-har"]), false);
  });
});
