import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { classifyScriptUrl } from "./browser-scripts-parse.js";
import { checkBrowserScripts } from "./check-browser-scripts.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const malformedVersion = "https://unpkg.com/fixture@%ZZ/dist.js";

it("treats a malformed CDN version as unpinned and accepts an encoded exact version", () => {
  assert.deepEqual(classifyScriptUrl(malformedVersion), {
    host: "unpkg.com",
    pin: "mutable",
    reason: "invalid version encoding",
  });
  assert.deepEqual(classifyScriptUrl("https://unpkg.com/fixture@%31.2.3/dist.js"), {
    host: "unpkg.com",
    pin: "pinned",
  });
});

it("keeps other browser findings when a CDN URL has a malformed version", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-browser-cdn-version-"));
  t.after(() => rmTemp(root));
  writeFileSync(
    join(root, "checkout.html"),
    [
      '<meta http-equiv="Content-Security-Policy" content="default-src self">',
      `<script src="${malformedVersion}"></script>`,
      '<script src="https://example.invalid/checkout.js"></script>',
      '<input autocomplete="cc-number">',
    ].join("\n"),
  );
  const row = await checkBrowserScripts(root);
  assert.equal(row.status, "fail");
  assert.match(row.detail, /invalid version encoding/);
  assert.ok(
    row.findingSources?.some(
      ({ evidence }) =>
        evidence.status === "located" &&
        evidence.locations.some(
          ({ line, pattern }) => line === 3 && pattern === "browser-script-on-payment-page",
        ),
    ),
    "the second script still has finding evidence from its physical line",
  );
});
