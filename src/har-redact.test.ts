import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { redactHar } from "./har-redact.js";
import { checkGitignore } from "./check-gitignore.js";

// Joined dynamically so GitHub push protection does not read synthetic test fixtures as live tokens.
const FAKE_STRIPE = ["sk", "live", "AbCdEfGhIjKlMnOpQrSt1234"].join("_");
const FAKE_GH = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");

const SAMPLE_HAR = JSON.stringify({
  log: {
    version: "1.2",
    entries: [
      {
        request: {
          method: "POST",
          url: "https://api.example.com/callback?code=oauth_code_123456&state=abc&page=1",
          headers: [
            { name: "Authorization", value: "Bearer super_secret_bearer_token_999" },
            { name: "Cookie", value: "sid=abc123session" },
            { name: "X-Api-Key", value: "raw-api-key-val" },
            { name: "Content-Type", value: "application/json" },
          ],
          cookies: [{ name: "sid", value: "abc123session" }],
          queryString: [
            { name: "code", value: "oauth_code_123456" },
            { name: "page", value: "1" },
          ],
          postData: {
            mimeType: "application/json",
            text: JSON.stringify({ api_key: FAKE_STRIPE }),
          },
        },
        response: {
          status: 200,
          headers: [{ name: "Set-Cookie", value: "sid=new_session_secret; HttpOnly" }],
          cookies: [{ name: "sid", value: "new_session_secret" }],
          content: {
            mimeType: "application/json",
            text: JSON.stringify({ token: FAKE_GH }),
          },
        },
      },
    ],
  },
});

describe("redactHar", () => {
  it("strips auth headers, cookies, sensitive query params, and secret-shaped bodies", () => {
    const { redacted, stats } = redactHar(SAMPLE_HAR);
    assert.equal(stats.entries, 1);
    assert.equal(stats.headersRedacted, 4);
    assert.equal(stats.cookiesRedacted, 2);
    assert.ok(stats.paramsRedacted >= 2);
    assert.equal(stats.bodyRedactions, 2);
    for (const leaked of [
      "super_secret_bearer_token_999",
      "abc123session",
      "raw-api-key-val",
      "oauth_code_123456",
      FAKE_STRIPE,
      "new_session_secret",
      FAKE_GH,
    ]) {
      assert.ok(!redacted.includes(leaked), `must redact ${leaked}`);
    }
    assert.ok(redacted.includes("application/json"));
    assert.ok(redacted.includes("page=1"));
  });

  it("rejects non-JSON or non-HAR input cleanly", () => {
    assert.throws(() => redactHar("not json"), /not valid JSON/);
    assert.throws(() => redactHar("{}"), /missing log\.entries/);
  });
});

describe("checkGitignore *.har coverage", () => {
  it("requires *.har in .gitignore so raw browser/mitmproxy captures stay untracked", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-har-gi-"));
    t.after(() => rmTemp(dir));
    execFileSync("git", ["init", "-q", dir]);
    writeFileSync(join(dir, ".gitignore"), ".env\n");
    const r1 = await checkGitignore(dir);
    assert.ok(r1.missingPatterns.some((m) => m.pattern === "*.har"));

    writeFileSync(join(dir, ".gitignore"), ".env\n*.har\n");
    const r2 = await checkGitignore(dir);
    assert.ok(!r2.missingPatterns.some((m) => m.pattern === "*.har"));
  });
});
