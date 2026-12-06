import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { modelProvenance } from "./model-artifact-provenance.js";

const root = mkdtempSync(join(tmpdir(), "kit-model-provenance-"));
after(() => rmSync(root, { recursive: true, force: true }));
const SHA = createHash("sha256").update("abcde").digest("hex");

function file(name: string, sidecars: Record<string, string> = {}): string {
  const p = join(root, name);
  writeFileSync(p, "abcde");
  for (const [ext, text] of Object.entries(sidecars)) writeFileSync(`${p}${ext}`, text);
  return p;
}

describe("modelProvenance", () => {
  it("is unverified, with no mismatch, when there is no sidecar", async () => {
    assert.deepEqual(await modelProvenance(file("none.gguf")), {
      verified: false,
      signaturePresent: false,
    });
  });

  it("verifies a matching hash, bare or as a BSD line", async () => {
    assert.equal((await modelProvenance(file("a.gguf", { ".sha256": SHA }))).verified, true);
    const bsd = `SHA256 (b.gguf) = ${SHA}\n`;
    assert.equal((await modelProvenance(file("b.gguf", { ".sha256": bsd }))).verified, true);
  });

  it("names both hashes on a mismatch", async () => {
    const r = await modelProvenance(file("c.gguf", { ".sha256": "1".repeat(64) }));
    assert.equal(r.verified, false);
    assert.match(
      r.checksumMismatch ?? "",
      new RegExp(`the file is ${SHA}; c\\.gguf\\.sha256 says 1{64}`),
    );
  });

  it("fails a sidecar that names the hash for another file only", async () => {
    const r = await modelProvenance(file("d.gguf", { ".sha256": `${SHA}  other.gguf\n` }));
    assert.match(r.checksumMismatch ?? "", /names no SHA-256 for d\.gguf/);
  });

  it("fails a sidecar that names two different hashes", async () => {
    const text = `${SHA}  e.gguf\n${"2".repeat(64)}  e.gguf\n`;
    const r = await modelProvenance(file("e.gguf", { ".sha256": text }));
    assert.match(r.checksumMismatch ?? "", /2 different hashes/);
  });

  it("fails a sidecar next to a folder", async () => {
    const dir = join(root, "repo");
    mkdirSync(dir);
    writeFileSync(`${dir}.sha256`, SHA);
    const r = await modelProvenance(dir);
    assert.equal(r.verified, false);
    assert.match(r.checksumMismatch ?? "", /not a file/);
  });

  it("reports a .sig as present and never as verified", async () => {
    const r = await modelProvenance(file("f.gguf", { ".sig": "" }));
    assert.deepEqual(r, { verified: false, signaturePresent: true });
  });
});

describe("modelProvenance sidecar size", () => {
  it("does not read a sidecar larger than a checksum file", async () => {
    const r = await modelProvenance(
      file("big.gguf", { ".sha256": `${SHA}\n${"#".repeat(70_000)}` }),
    );
    assert.equal(r.verified, false);
    assert.match(r.checksumMismatch ?? "", /larger than a checksum file/);
  });
});
