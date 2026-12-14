import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildAttestationPayload,
  emitAttestation,
  pinEd25519Fingerprint,
  signAttestation,
  verifyAttestation,
  type Attestation,
} from "./check-attestation.js";
import { computeResultsDigest } from "./check-attestation-v2.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const BASE_INPUT = {
  command: "check" as const,
  kitVersion: "7.11.0",
  overallOk: true,
  results: { passed: 12, failed: 0, warnings: 0, skipped: 1 },
  scannersRan: [
    { id: "trivy", status: "ran", version: "0.58.1", db_id: "2026-12-14T00:00:00Z" },
    { id: "semgrep", status: "ran", version: "1.99.0" },
  ],
  timestamp: "2026-12-14T10:00:00.000Z",
};

describe("check-attestation v2 schema and digest integrity", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-att-v2-"));
  });
  afterEach(() => rmTemp(dir));

  it("emits v2 with repo, commit, results_digest, and scanner provenance and verifies cleanly", async () => {
    const payload = buildAttestationPayload({
      ...BASE_INPUT,
      schemaVersion: 2,
      repo: "sandstream/kit",
      commit: "a".repeat(40),
    });
    assert.equal(payload.schema, "kit-check-attestation/v2");
    assert.equal(payload.repo, "sandstream/kit");
    assert.equal(payload.commit, "a".repeat(40));
    assert.equal(payload.results_digest, computeResultsDigest(BASE_INPUT));

    const att = await signAttestation(payload, { dir, preferEd25519: true });
    assert.equal(att.sig_alg, "ed25519");
    const unpinned = await verifyAttestation(att, { dir });
    assert.equal(unpinned.status, "unverified-authenticity");
    await pinEd25519Fingerprint(unpinned.fingerprint!, dir);
    const verified = await verifyAttestation(att, { dir });
    assert.equal(verified.ok, true);
    assert.equal(verified.status, "ok");

    const tampered: Attestation = { ...att, commit: "b".repeat(40) };
    assert.equal((await verifyAttestation(tampered, { dir })).ok, false);
  });

  it("appends each --attest v2 run to the .kit-audit.jsonl hash chain", async () => {
    const repo = mkdtempSync(join(tmpdir(), "kit-att-repo-"));
    try {
      const env = {
        ...process.env,
        GIT_AUTHOR_NAME: "T",
        GIT_AUTHOR_EMAIL: "t@e",
        GIT_COMMITTER_NAME: "T",
        GIT_COMMITTER_EMAIL: "t@e",
      };
      execFileSync("git", ["init", "-q"], { cwd: repo, env });
      writeFileSync(join(repo, "README.md"), "ok\n");
      execFileSync("git", ["add", "README.md"], { cwd: repo, env });
      execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: repo, env });

      const emitted = await emitAttestation({ ...BASE_INPUT, schemaVersion: 2 }, repo, dir, {
        preferEd25519: true,
        appendAudit: true,
      });
      assert.ok(emitted);
      assert.equal(emitted.att.schema, "kit-check-attestation/v2");
      assert.match(emitted.att.commit ?? "", /^[0-9a-f]{40}$/);
      assert.equal(emitted.att.sig_alg, "ed25519");

      const auditLog = await readFile(join(repo, ".kit-audit.jsonl"), "utf-8");
      const entry = JSON.parse(auditLog.trim().split("\n").at(-1)!) as {
        operation: string;
        success: boolean;
        metadata: { schema: string; sig_alg: string; commit: string; results_digest: string };
      };
      assert.equal(entry.operation, "check-attestation:check");
      assert.equal(entry.success, true);
      assert.equal(entry.metadata.schema, "kit-check-attestation/v2");
      assert.equal(entry.metadata.sig_alg, "ed25519");
      assert.equal(entry.metadata.commit, emitted.att.commit);
      assert.equal(entry.metadata.results_digest, emitted.att.results_digest);
    } finally {
      rmTemp(repo);
    }
  });
});
