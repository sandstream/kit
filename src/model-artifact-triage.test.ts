import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  triageModelArtifact,
  triageModelFolder,
  walkModelFolder,
} from "./model-artifact-triage.js";

describe("triageModelArtifact", () => {
  it("FAILS a pickle-family (code-exec-on-load) format with high confidence", () => {
    for (const f of ["model.pkl", "weights.pt", "ckpt.bin", "x.ckpt", "a.pth"]) {
      const r = triageModelArtifact(f, { provenanceVerified: true });
      assert.equal(r.formatRisk, "code-exec", f);
      assert.equal(r.passed, false, f);
      assert.ok(
        r.findings.some((x) => x.confidence === "high"),
        f,
      );
    }
  });

  it("passes .safetensors (data-only) but keeps an untrusted-data advisory", () => {
    const r = triageModelArtifact("model.safetensors", { provenanceVerified: true });
    assert.equal(r.formatRisk, "data-only");
    assert.equal(r.passed, true);
    assert.ok(r.findings.every((x) => x.confidence === "heuristic"));
  });

  it("flags .gguf as loader-hardening-sensitive (advisory, still passes)", () => {
    const r = triageModelArtifact("llama.gguf", { provenanceVerified: true });
    assert.equal(r.formatRisk, "loader-hardening");
    assert.equal(r.passed, true);
    assert.ok(r.findings.some((x) => /loader-hardening/.test(x.label)));
  });

  it("treats an unknown extension as untrusted (advisory)", () => {
    const r = triageModelArtifact("weights.xyz", { provenanceVerified: true });
    assert.equal(r.formatRisk, "unknown");
    assert.equal(r.passed, true);
  });

  it("adds an unverified-provenance finding when no verification is supplied", () => {
    const r = triageModelArtifact("model.safetensors");
    assert.ok(r.findings.some((x) => /provenance/.test(x.label)));
  });

  it("flags a zero-byte artifact", () => {
    const r = triageModelArtifact("model.gguf", { sizeBytes: 0, provenanceVerified: true });
    assert.ok(r.findings.some((x) => /zero-byte/.test(x.label)));
  });

  it("is deterministic and strips the directory (basename only)", () => {
    const a = triageModelArtifact("/tmp/downloads/model.pkl");
    const b = triageModelArtifact("model.pkl");
    assert.equal(a.artifact, "model.pkl");
    assert.equal(a.formatRisk, b.formatRisk);
    assert.equal(a.passed, b.passed);
  });
});

describe("triageModelArtifact provenance inputs", () => {
  it("fails on a checksum mismatch, even for a data-only format", () => {
    const r = triageModelArtifact("m.safetensors", {
      checksumMismatch: "the file is a; it says b",
    });
    assert.equal(r.passed, false);
    assert.ok(r.findings.some((f) => f.confidence === "high" && f.label === "checksum mismatch"));
  });

  it("reports a present signature as not verified and keeps unverified provenance", () => {
    const r = triageModelArtifact("m.gguf", { signaturePresent: true });
    assert.equal(r.passed, true);
    assert.ok(r.findings.some((f) => f.label === "signature present, not verified"));
    assert.ok(r.findings.some((f) => f.label === "unverified provenance"));
  });
});

describe("triageModelFolder", () => {
  it("fails when any file in the folder is in the code-exec family", () => {
    const r = triageModelFolder("hf-repo", {
      files: ["config.json", "pytorch_model.bin", "sub/model.safetensors"],
      truncated: false,
      skippedLinks: [],
    });
    assert.equal(r.formatRisk, "code-exec");
    assert.equal(r.passed, false);
    assert.ok(
      r.findings.some((f) => f.confidence === "high" && /pytorch_model\.bin/.test(f.label)),
    );
  });

  it("takes the riskiest class: loader-hardening over data-only over unknown", () => {
    const r = triageModelFolder("d", {
      files: ["README.md", "a.safetensors", "b.gguf"],
      truncated: false,
      skippedLinks: [],
    });
    assert.equal(r.formatRisk, "loader-hardening");
    assert.equal(r.passed, true);
  });

  it("says unknown when no file has a model format", () => {
    const r = triageModelFolder("d", { files: ["README.md"], truncated: false, skippedLinks: [] });
    assert.equal(r.formatRisk, "unknown");
    assert.ok(r.findings.some((f) => /no model file/.test(f.label)));
  });

  it("fails closed when the walk stopped before reading every file", () => {
    const r = triageModelFolder("d", {
      files: ["a.safetensors"],
      truncated: true,
      skippedLinks: [],
    });
    assert.equal(r.passed, false);
  });
});

describe("walkModelFolder", () => {
  it("stops at the file limit and says so", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-model-walk-"));
    try {
      for (let i = 0; i < 5; i++) writeFileSync(join(dir, `f${i}.json`), "{}");
      const w = walkModelFolder(dir, { maxFiles: 3, maxDepth: 4 });
      assert.equal(w.files.length, 3);
      assert.equal(w.truncated, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stops at the depth limit, skips .git, and returns paths with forward slashes", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-model-walk-"));
    try {
      mkdirSync(join(dir, "a", "b"), { recursive: true });
      mkdirSync(join(dir, ".git"));
      writeFileSync(join(dir, ".git", "HEAD"), "x");
      writeFileSync(join(dir, "a", "m.pt"), "x");
      writeFileSync(join(dir, "a", "b", "deep.pt"), "x");
      const shallow = walkModelFolder(dir, { maxFiles: 100, maxDepth: 1 });
      assert.deepEqual(shallow.files, ["a/m.pt"]);
      assert.equal(shallow.truncated, true);
      const full = walkModelFolder(dir, { maxFiles: 100, maxDepth: 4 });
      assert.deepEqual(full.files.sort(), ["a/b/deep.pt", "a/m.pt"]);
      assert.equal(full.truncated, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("walkModelFolder and symlinks", () => {
  it("names a symlinked folder without descending into it", (t) => {
    if (process.platform === "win32") {
      t.skip("creating a symlink needs Developer Mode or admin rights on Windows");
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "kit-model-walk-"));
    const outside = mkdtempSync(join(tmpdir(), "kit-model-walk-out-"));
    try {
      writeFileSync(join(outside, "evil.pkl"), "x");
      symlinkSync(outside, join(dir, "weights"));
      const w = walkModelFolder(dir);
      assert.deepEqual(w.files, []);
      assert.deepEqual(w.skippedLinks, ["weights"]);
      const r = triageModelFolder(dir, w);
      assert.ok(r.findings.some((f) => /symlink\(s\) not followed: weights/.test(f.label)));
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });
});
