/**
 * `kit triage model <folder>`: a model folder (the form `hf download` and a hub clone produce) is
 * triaged file by file. A pickle-family file inside it fails the folder exactly as it fails on its
 * own. Fixtures are shape-only: a few bytes under a model file name, never a real model.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, describe, it } from "node:test";
import { cmdTriage } from "./triage.js";

const savedArgv = process.argv;
afterEach(() => {
  process.argv = savedArgv;
});

const root = mkdtempSync(join(tmpdir(), "kit-triage-model-folder-"));
after(() => rmSync(root, { recursive: true, force: true }));

function folder(name: string, files: Record<string, string>): string {
  const dir = join(root, name);
  for (const [rel, body] of Object.entries(files)) {
    const p = join(dir, ...rel.split("/"));
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, body);
  }
  return dir;
}

async function triageJson(
  ...args: string[]
): Promise<{ ok: boolean; json: Record<string, unknown> }> {
  process.argv = [process.execPath, "kit", "triage", "model", ...args, "--json"];
  const out: string[] = [];
  const log = console.log;
  const error = console.error;
  console.log = (...a: unknown[]) => void out.push(a.join(" "));
  console.error = () => {};
  try {
    const ok = await cmdTriage();
    return { ok, json: JSON.parse(out.join("\n")) as Record<string, unknown> };
  } finally {
    console.log = log;
    console.error = error;
  }
}

describe("kit triage model <folder>", () => {
  it("fails a hub-style folder that holds a pickle pytorch_model.bin", async () => {
    const dir = folder("hf-repo", {
      "pytorch_model.bin": "abcde",
      "config.json": "{}",
      "tokenizer.json": "{}",
    });
    const r = await triageJson(dir);
    assert.equal(r.ok, false);
    assert.equal(r.json.passed, false);
    assert.equal(r.json.formatRisk, "code-exec");
    const findings = r.json.findings as { label: string; confidence: string }[];
    assert.ok(findings.some((f) => f.confidence === "high" && /pytorch_model\.bin/.test(f.label)));
  });

  for (const ext of [".pt", ".pth", ".ckpt", ".pkl"]) {
    it(`fails a folder that holds a ${ext} file, also one level down`, async () => {
      const dir = folder(`nested-${ext.slice(1)}`, {
        [`sub/weights${ext}`]: "abcde",
        "README.md": "x",
      });
      const r = await triageJson(dir);
      assert.equal(r.ok, false, ext);
      assert.equal(r.json.formatRisk, "code-exec", ext);
    });
  }

  it("passes a safetensors-only folder as data-only, with advisories", async () => {
    const dir = folder("st-repo", { "model.safetensors": "abcde", "config.json": "{}" });
    const r = await triageJson(dir);
    assert.equal(r.ok, true);
    assert.equal(r.json.formatRisk, "data-only");
  });

  it("reports a gguf folder as loader-hardening, not unknown", async () => {
    const dir = folder("gguf-repo", { "m.Q4_K_M.gguf": "abcde", "README.md": "x" });
    const r = await triageJson(dir);
    assert.equal(r.ok, true);
    assert.equal(r.json.formatRisk, "loader-hardening");
  });

  it("classifies a symlinked file by its own name without following it", async (t) => {
    if (process.platform === "win32") {
      t.skip("creating a symlink needs Developer Mode or admin rights on Windows");
      return;
    }
    const blobs = folder("blobs", { abc123: "abcde" });
    const dir = folder("snapshot", { "config.json": "{}" });
    symlinkSync(join(blobs, "abc123"), join(dir, "pytorch_model.bin"));
    const r = await triageJson(dir);
    assert.equal(r.ok, false);
    assert.equal(r.json.formatRisk, "code-exec");
  });
});
