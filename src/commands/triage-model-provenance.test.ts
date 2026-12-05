/**
 * `kit triage model <file>` and its sidecars. A `<file>.sha256` counts as provenance only when it
 * names the file's real SHA-256; anything else fails. A `<file>.sig` is reported as present and
 * not verified: kit does not verify it here, so it never clears "unverified provenance".
 * Fixtures are shape-only: five bytes under a model file name, never a real model.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, describe, it } from "node:test";
import { cmdTriage } from "./triage.js";

const savedArgv = process.argv;
afterEach(() => {
  process.argv = savedArgv;
});

const root = mkdtempSync(join(tmpdir(), "kit-triage-model-provenance-"));
after(() => rmSync(root, { recursive: true, force: true }));

const BYTES = "abcde";
const SHA = createHash("sha256").update(BYTES).digest("hex");

interface Finding {
  label: string;
  confidence: string;
}

async function triageJson(path: string): Promise<{ ok: boolean; findings: Finding[] }> {
  process.argv = [process.execPath, "kit", "triage", "model", path, "--json"];
  const out: string[] = [];
  const log = console.log;
  const error = console.error;
  console.log = (...a: unknown[]) => void out.push(a.join(" "));
  console.error = () => {};
  try {
    const ok = await cmdTriage();
    const json = JSON.parse(out.join("\n")) as { findings: Finding[] };
    return { ok, findings: json.findings };
  } finally {
    console.log = log;
    console.error = error;
  }
}

function model(name: string, body: string, sidecars: Record<string, string>): string {
  const p = join(root, name);
  writeFileSync(p, body);
  for (const [ext, text] of Object.entries(sidecars)) writeFileSync(`${p}${ext}`, text);
  return p;
}

const has = (fs: Finding[], re: RegExp): boolean => fs.some((f) => re.test(f.label));

describe("kit triage model: .sha256 sidecar", () => {
  it("fails when the .sha256 names a different hash", async () => {
    const r = await triageJson(model("m3.gguf", BYTES, { ".sha256": `${"0".repeat(64)}\n` }));
    assert.equal(r.ok, false);
    assert.ok(r.findings.some((f) => f.confidence === "high" && /checksum mismatch/.test(f.label)));
    assert.ok(!has(r.findings, /^verified/));
  });

  it("fails when the .sha256 is empty or names no hash", async () => {
    for (const [name, text] of [
      ["empty.gguf", ""],
      ["junk.gguf", "not a hash\n"],
    ] as const) {
      const r = await triageJson(model(name, BYTES, { ".sha256": text }));
      assert.equal(r.ok, false, name);
      assert.ok(has(r.findings, /checksum/), name);
    }
  });

  it("counts a matching bare hash as verified provenance", async () => {
    const r = await triageJson(model("good.gguf", BYTES, { ".sha256": `${SHA}\n` }));
    assert.equal(r.ok, true);
    assert.ok(!has(r.findings, /unverified provenance/));
  });

  it("counts a matching GNU sha256sum line (upper-case hex) as verified provenance", async () => {
    const r = await triageJson(
      model("gnu.gguf", BYTES, { ".sha256": `${SHA.toUpperCase()}  gnu.gguf\n` }),
    );
    assert.equal(r.ok, true);
    assert.ok(!has(r.findings, /unverified provenance/));
  });
});

describe("kit triage model: .sig sidecar", () => {
  it("reports an empty .sig as present, not verified, and keeps unverified provenance", async () => {
    const r = await triageJson(model("m4.gguf", "", { ".sig": "" }));
    assert.equal(r.ok, true);
    assert.ok(has(r.findings, /signature present, not verified/));
    assert.ok(has(r.findings, /unverified provenance/));
  });

  it("does not let a .sig stand in for a wrong .sha256", async () => {
    const r = await triageJson(
      model("both.gguf", BYTES, { ".sha256": `${"f".repeat(64)}\n`, ".sig": "x" }),
    );
    assert.equal(r.ok, false);
  });
});
