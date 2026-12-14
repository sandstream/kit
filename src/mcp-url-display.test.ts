/**
 * An MCP URL in a finding keeps its host and path and loses its credential parts
 * (kit-research `turnstone-vs-kit`). Values here are neutral placeholders.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { auditMcpServers, isLoopbackUrl } from "./agent-audit.js";
import { displayMcpUrl } from "./mcp-url-display.js";

const CAP = "0123456789abcdef".repeat(4);

describe("displayMcpUrl", () => {
  it("masks a capability path segment, keeping the last four characters", () => {
    assert.equal(
      displayMcpUrl(`http://127.0.0.1:43123/mcp/${CAP}`),
      "http://127.0.0.1:43123/mcp/…cdef",
    );
  });
  it("masks every query value and keeps the names", () => {
    assert.equal(
      displayMcpUrl("http://127.0.0.1:1/mcp?token=placeholdervalue0001&mode=x"),
      "http://127.0.0.1:1/mcp?token=…0001&mode=…",
    );
  });
  it("drops the user and password and a fragment", () => {
    assert.equal(
      displayMcpUrl("http://user:pwplaceholder0002@127.0.0.1:2/mcp#k=v"),
      "http://…@127.0.0.1:2/mcp#…",
    );
  });
  it("keeps an ordinary URL as it is", () => {
    for (const u of [
      "http://127.0.0.1:8080/mcp",
      "http://mcp.internal:8080/",
      "http://localhost:3000/v1/streamable-http-transport",
    ])
      assert.equal(displayMcpUrl(u), u);
  });
  it("masks a string that is not a URL whole", () => {
    assert.equal(displayMcpUrl("not a url at all"), "… all");
  });
});

describe("auditMcpServers prints no credential of the URL it flags", () => {
  const cfg = JSON.stringify({
    mcpServers: {
      cap: { url: `http://127.0.0.1:43123/mcp/${CAP}` },
      q: { url: "http://127.0.0.1:43124/mcp?token=placeholdervalue0001" },
      u: { url: "http://user:pwplaceholder0002@127.0.0.1:43125/mcp" },
      remote: { url: `http://mcp.example.invalid/hook/${CAP}` },
    },
  });
  const hits = auditMcpServers(cfg);
  it("flags all four, with the host still readable for the loopback split", () => {
    assert.equal(hits.length, 4);
    const urlOf = (h: string) => h.slice(h.indexOf("→ ") + 2);
    assert.deepEqual(
      hits.map((h) => isLoopbackUrl(urlOf(h))),
      [true, true, true, false],
    );
  });
  it("holds none of the credential values", () => {
    const text = hits.join("\n");
    for (const secret of [CAP, "placeholdervalue0001", "pwplaceholder0002", "user:"])
      assert.ok(!text.includes(secret), `${secret} printed in: ${text}`);
  });
});
