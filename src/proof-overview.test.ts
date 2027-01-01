import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519Fingerprint } from "./check-attestation.js";
import { issueGateProbe, recordGateProbeRefusal } from "./gate-probe.js";
import { loadOrCreateIdentity } from "./identity.js";
import { publishProofBundle } from "./proof-folder.js";
import { formatCompanyProofOverview, readCompanyProofOverview } from "./proof-overview.js";
import { buildReviewReceipt, signReviewReceiptEd25519 } from "./review-receipt.js";
import { REVIEW_RECEIPT_FILE } from "./review-receipt-worktree.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const HEAD = "a".repeat(40);
const BASE = "b".repeat(40);

function writeSignedReceipt(repo: string, idDir: string, createdAt: string, gaps = false) {
  const receipt = buildReviewReceipt({
    repo: "sandstream/kit",
    pr: 7,
    localHead: HEAD,
    remoteHead: HEAD,
    baseBranch: "main",
    baseHead: BASE,
    policyBranch: "main",
    policyHead: BASE,
    createdAt,
    gate: { command: "kit review --receipt", exitCode: 0, stdout: "", stderr: "" },
    checks: [{ name: "linux", status: "COMPLETED", conclusion: "SUCCESS", url: "" }],
    threads: [],
    changedPaths: ["src/a.ts"],
    protectedPaths: [],
    notChecked: gaps
      ? [
          {
            category: "no-human-review",
            kind: "gap",
            subject: "human",
            detail: "No human approval",
          },
        ]
      : [],
  });
  writeFileSync(
    join(repo, REVIEW_RECEIPT_FILE),
    JSON.stringify(signReviewReceiptEd25519(receipt, { identityDir: idDir })),
  );
}

describe("readCompanyProofOverview: ok, missing, and stale (step 3b)", () => {
  it("marks fresh trusted gap-free bundles ok, and flags missing and stale receipts", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-proof-3b-ok-"));
    try {
      const companyDir = join(dir, "company");
      const idTrusted = join(dir, "id-trusted");
      const trustedFp = ed25519Fingerprint(loadOrCreateIdentity(idTrusted).identity.publicKey);
      mkdirSync(companyDir, { recursive: true });
      const trustedKeysFile = join(dir, "reader-keys.json");
      writeFileSync(trustedKeysFile, JSON.stringify({ keys: [trustedFp] }));
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");

      const repoOk = join(dir, "repo-ok");
      mkdirSync(repoOk, { recursive: true });
      const proofOk = join(dir, "proof-ok.jsonl");
      const p1 = issueGateProbe({ file: proofOk, cwd: repoOk, kitVersion: "7.16.0", nowMs: t0 });
      recordGateProbeRefusal(p1.code, {
        file: proofOk,
        cwd: repoOk,
        home: dir,
        env: {},
        kitVersion: "7.16.0",
        nowMs: t0 + 1000,
      });
      writeSignedReceipt(repoOk, idTrusted, new Date(t0 + 2000).toISOString(), false);
      publishProofBundle({
        companyDir,
        cwd: repoOk,
        home: dir,
        identityDir: idTrusted,
        proofFile: proofOk,
        kitVersion: "7.16.0",
        machineName: "mac-clean",
        nowMs: t0 + 3000,
      });

      const repoMissing = join(dir, "repo-missing");
      mkdirSync(repoMissing, { recursive: true });
      publishProofBundle({
        companyDir,
        cwd: repoMissing,
        home: dir,
        identityDir: idTrusted,
        proofFile: join(dir, "empty.jsonl"),
        kitVersion: "7.16.0",
        machineName: "mac-missing",
        nowMs: t0 + 3000,
      });

      const repoStale = join(dir, "repo-stale");
      mkdirSync(repoStale, { recursive: true });
      writeSignedReceipt(repoStale, idTrusted, new Date(t0 - 10 * 86_400_000).toISOString(), false);
      publishProofBundle({
        companyDir,
        cwd: repoStale,
        home: dir,
        identityDir: idTrusted,
        proofFile: join(dir, "empty.jsonl"),
        kitVersion: "7.16.0",
        machineName: "mac-stale",
        nowMs: t0 + 3000,
      });

      const overview = readCompanyProofOverview(companyDir, {
        nowMs: t0 + 10_000,
        trustedKeysFile,
      });
      const byMachine = new Map(overview.entries.map((e) => [e.machine.split(":")[0], e]));
      assert.equal(byMachine.get("mac-clean")?.status, "ok");
      assert.equal(byMachine.get("mac-missing")?.status, "missing");
      assert.equal(byMachine.get("mac-missing")?.receipt_status, "missing");
      assert.equal(byMachine.get("mac-stale")?.status, "stale");
      assert.equal(byMachine.get("mac-stale")?.receipt_status, "stale");
      const text = formatCompanyProofOverview(overview);
      assert.match(text, /mac-clean/);
      assert.match(text, /missing/);
      assert.match(text, /stale/);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("readCompanyProofOverview: tampered and untrusted (step 3b)", () => {
  it("flags tampered bundles and untrusted keys as unverifiable, never ok", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-proof-3b-bad-"));
    try {
      const companyDir = join(dir, "company");
      const idTrusted = join(dir, "id-trusted");
      const idRogue = join(dir, "id-rogue");
      const trustedFp = ed25519Fingerprint(loadOrCreateIdentity(idTrusted).identity.publicKey);
      mkdirSync(companyDir, { recursive: true });
      const trustedKeysFile = join(dir, "reader-keys.json");
      writeFileSync(trustedKeysFile, JSON.stringify({ keys: [trustedFp] }));
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");

      const repoTampered = join(dir, "repo-tampered");
      mkdirSync(repoTampered, { recursive: true });
      writeSignedReceipt(repoTampered, idTrusted, new Date(t0 + 2000).toISOString(), false);
      const tampered = publishProofBundle({
        companyDir,
        cwd: repoTampered,
        home: dir,
        identityDir: idTrusted,
        proofFile: join(dir, "empty.jsonl"),
        kitVersion: "7.16.0",
        machineName: "mac-tampered",
        nowMs: t0 + 3000,
      });
      const badJson = JSON.parse(readFileSync(tampered.path, "utf8"));
      badJson.project = "evil/forged";
      writeFileSync(tampered.path, JSON.stringify(badJson));

      const repoRogue = join(dir, "repo-rogue");
      mkdirSync(repoRogue, { recursive: true });
      writeSignedReceipt(repoRogue, idRogue, new Date(t0 + 2000).toISOString(), false);
      publishProofBundle({
        companyDir,
        cwd: repoRogue,
        home: dir,
        identityDir: idRogue,
        proofFile: join(dir, "empty.jsonl"),
        kitVersion: "7.16.0",
        machineName: "mac-rogue",
        nowMs: t0 + 3000,
      });

      const overview = readCompanyProofOverview(companyDir, {
        nowMs: t0 + 10_000,
        trustedKeysFile,
      });
      const byMachine = new Map(overview.entries.map((e) => [e.machine.split(":")[0], e]));
      assert.equal(byMachine.get("mac-tampered")?.status, "unverifiable");
      assert.equal(byMachine.get("mac-rogue")?.status, "unverifiable");
      assert.match(formatCompanyProofOverview(overview), /unverifiable/);
    } finally {
      rmTemp(dir);
    }
  });
});
