import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { fetchEgressDenial, fetchToolCall, UNGATED_FETCH_TOOLS } from "./fetch-tool.js";

const ALLOW = ["api.acme.com", ".docs.acme.com"];

describe("fetchToolCall", () => {
  it("reads WebFetch's url and nothing else", () => {
    assert.deepEqual(fetchToolCall({ tool_name: "WebFetch", tool_input: { url: "u" } }), {
      url: "u",
    });
    assert.deepEqual(fetchToolCall({ tool_name: "WebFetch" }), { url: undefined });
    assert.equal(fetchToolCall({ tool_name: "Bash", tool_input: { url: "u" } }), null);
    assert.equal(fetchToolCall(null), null);
    assert.equal(fetchToolCall("WebFetch"), null);
  });
});

describe("fetchEgressDenial", () => {
  it("allows an in-scope host, suffix entries included", () => {
    assert.equal(fetchEgressDenial("https://api.acme.com/v1", ALLOW), null);
    assert.equal(fetchEgressDenial("http://x.docs.acme.com/", ALLOW), null);
  });

  it("denies an off-scope host and every host with no verified scope", () => {
    assert.match(fetchEgressDenial("https://evil.example/", ALLOW) ?? "", /outside.*evil\.example/);
    assert.match(fetchEgressDenial("https://api.acme.com/", null) ?? "", /no verified scope/);
  });

  it("denies what it cannot read as an absolute http(s) URL", () => {
    for (const url of [undefined, 7, "", "nope", "api.acme.com", "file:///etc/passwd", "data:,x"]) {
      assert.match(fetchEgressDenial(url, ALLOW) ?? "", /not an absolute http\(s\) URL/);
    }
  });

  it("compares the parsed host: userinfo and IDN cannot pass as an allowed host", () => {
    assert.ok(fetchEgressDenial("https://api.acme.com@evil.example/", ALLOW));
    assert.ok(fetchEgressDenial("https://api.acmе.com/", ALLOW)); // Cyrillic "е"
    assert.ok(fetchEgressDenial("https://api.acme.com.evil.example/", ALLOW));
  });

  it("names the harnesses whose fetch tools stay ungated", () => {
    for (const name of ["WebSearch", "Codex", "Cursor", "Gemini CLI", "OpenCode"]) {
      assert.ok(UNGATED_FETCH_TOOLS.includes(name), name);
    }
  });
});
