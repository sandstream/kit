import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkCryptoInventory } from "./check-crypto-inventory.js";
import { scanTlsSettings } from "./tls-settings.js";

const CASES: [string, string, string | null][] = [
  ["a.ts", 'https.createServer({ minVersion: "TLSv1.1" })', "TLS 1.1 old"],
  ["a.js", "tls.DEFAULT_MIN_VERSION = 'TLSv1'", "TLS 1.0 old"],
  ["a.js", 'secureProtocol: "TLSv1_2_method"', "TLS 1.2"],
  ["a.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "TLS 1.0 old"],
  ["a.py", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2", "TLS 1.2"],
  ["a.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)", null],
  ["a.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}", "TLS 1.0 old"],
  ["a.go", "MinVersion: tls.VersionTLS13,", "TLS 1.3"],
  ["a.rb", "ctx.min_version = OpenSSL::SSL::TLS1_1_VERSION", "TLS 1.1 old"],
  ["a.cs", "o.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls11;", "TLS 1.1 old"],
  ["a.cs", "SecurityProtocolType.Tls", "TLS 1.0 old"],
  ["A.java", 'SSLContext.getInstance("TLSv1.2")', "TLS 1.2"],
  ["A.java", 'SSLContext.getInstance("TLS")', null],
  ["nginx/site.conf", "    ssl_protocols TLSv1.2 TLSv1 TLSv1.3;", "TLS 1.0 old"],
  ["nginx/site.conf", "# ssl_protocols TLSv1;", null],
  ["a.ts", '// minVersion: "TLSv1"', null],
  ["notes.txt", 'minVersion: "TLSv1"', null],
];

describe("crypto inventory: TLS settings", () => {
  for (const [file, text, expected] of CASES) {
    it(`${file}: ${text.trim()}`, () => {
      const [s] = scanTlsSettings(text, file);
      assert.equal(s ? `${s.lowest}${s.old ? " old" : ""}` : null, expected);
    });
  }

  const row = async (files: Record<string, string>) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-tls-"));
    try {
      for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
      return await checkCryptoInventory(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  it("warns under TLS 1.2 and names the place", async () => {
    const r = await row({ "site.conf": "server {\n  ssl_protocols TLSv1.1 TLSv1.2;\n}\n" });
    assert.equal(r.status, "warn");
    assert.match(r.detail!, /allow TLS under 1\.2: site\.conf:2 TLS 1\.1/);
    assert.match(r.suggestion!, /TLS 1\.2/);
  });
  it("lists a modern setting without a warning", async () => {
    const r = await row({ "a.ts": 'export const o = { minVersion: "TLSv1.3" };\n' });
    assert.equal(r.status, "pass");
    assert.match(r.detail!, /1 TLS setting\(s\), lowest TLS 1\.3/);
  });
});
