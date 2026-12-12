import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { classifyScriptUrl } from "./browser-scripts-parse.js";
import { checkBrowserScripts } from "./check-browser-scripts.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const malformedVersion = "https://unpkg.com/fixture@%ZZ/dist.js";
const checkoutHtml =
  '<meta http-equiv="Content-Security-Policy" content="default-src self">\n' +
  '<script src="https://unpkg.com/fixture@%ZZ/dist.js"></script>\n' +
  '<script src="https://example.invalid/checkout.js"></script>\n' +
  '<input autocomplete="cc-number">';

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

function makeTempDir(t: { after: (fn: () => void) => void }) {
  const root = mkdtempSync(join(tmpdir(), "kit-browser-cdn-version-"));
  t.after(() => rmTemp(root));
  return {
    root,
    put(name: string, content: string) {
      writeFileSync(join(root, name), content);
    },
  };
}

it("keeps other browser findings when a CDN URL has a malformed version", async (t) => {
  const f = makeTempDir(t);
  f.put("checkout.html", checkoutHtml);
  const row = await checkBrowserScripts(f.root);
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
