import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519Fingerprint, pinEd25519Fingerprint } from "./check-attestation.js";
import { loadOrCreateIdentity } from "./identity.js";
import {
  buildReviewReceipt,
  signReviewReceipt,
  signReviewReceiptEd25519,
  verifyReviewReceipt,
  type SignedReviewReceipt,
} from "./review-receipt.js";
import { verifyReviewReceiptFile } from "./review-receipt-verify.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const HEAD = "a".repeat(40);
const BASE = "b".repeat(40);

function makeInput(head = HEAD) {
  return {
    repo: "sandstream/kit",
    pr: 42,
    localHead: head,
    remoteHead: head,
    baseBranch: "main",
    baseHead: BASE,
    policyBranch: "main",
    policyHead: BASE,
    createdAt: "2027-01-01T12:00:00.000Z",
    gate: { command: "kit review --receipt", exitCode: 0, stdout: "ok", stderr: "" },
    checks: [
      { name: "ci", status: "COMPLETED", conclusion: "SUCCESS", url: "https://example.test/1" },
    ],
    threads: [],
    changedPaths: ["src/a.ts"],
    protectedPaths: [],
  };
}

describe("Ed25519 review receipt signing and offline verification", () => {
  it("verifies on a second machine home with only the public key or pinned fingerprint", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rr-ed25519-"));
    try {
      const signerHome = join(dir, "signer");
      const verifierHome = join(dir, "verifier");
      mkdirSync(verifierHome, { recursive: true });
      const { identity } = loadOrCreateIdentity(signerHome);
      const signed = signReviewReceiptEd25519(buildReviewReceipt(makeInput()), {
        identityDir: signerHome,
      });
      assert.equal(signed.sig_alg, "ed25519");
      assert.equal(signed.public_key, identity.publicKey);
      assert.equal(signed.key_id, identity.id);

      // Unpinned on second machine: reported as unverified, never valid.
      const unpinned = verifyReviewReceipt(signed, null, HEAD);
      assert.equal(unpinned.ok, false);
      assert.equal(unpinned.status, "unverified-authenticity");

      // Valid with only the public key PEM (no private key, no secret).
      const withPem = verifyReviewReceipt(signed, null, HEAD, { expectedKey: identity.publicKey });
      assert.equal(withPem.ok, true);
      assert.equal(withPem.status, "ok");

      // Valid via fingerprint pinning from check-attestation on the second machine home.
      const fp = ed25519Fingerprint(identity.publicKey);
      await pinEd25519Fingerprint(fp, verifierHome);
      const withPin = verifyReviewReceipt(signed, null, HEAD, { pinnedFingerprint: fp });
      assert.equal(withPin.ok, true);
      assert.equal(existsSync(join(verifierHome, "identity.key")), false);
      assert.equal(existsSync(join(verifierHome, "audit-anchor.key")), false);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("Ed25519 review receipt tamper, downgrade and legacy HMAC checks", () => {
  it("rejects changed content, changed algorithm name, wrong key and missing key; never falls back to HMAC", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rr-tamper-"));
    try {
      const signerHome = join(dir, "signer");
      const otherHome = join(dir, "other");
      const { identity } = loadOrCreateIdentity(signerHome);
      const { identity: other } = loadOrCreateIdentity(otherHome);
      const signed = signReviewReceiptEd25519(buildReviewReceipt(makeInput()), {
        identityDir: signerHome,
      });
      const hmacKey = Buffer.alloc(32, 7);

      const changed = structuredClone(signed);
      changed.checks[0]!.conclusion = "FAILURE";
      assert.equal(
        verifyReviewReceipt(changed, null, HEAD, { expectedKey: identity.publicKey }).ok,
        false,
      );

      const wrongAlg = { ...signed, sig_alg: "ml-dsa-65" } as unknown as SignedReviewReceipt;
      assert.equal(
        verifyReviewReceipt(wrongAlg, hmacKey, HEAD, { expectedKey: identity.publicKey }).ok,
        false,
      );

      const downgrade = { ...signed, sig_alg: "hmac-sha256" } as SignedReviewReceipt;
      assert.equal(verifyReviewReceipt(downgrade, hmacKey, HEAD).ok, false);

      // Even if an HMAC key is supplied alongside an Ed25519 receipt, never fall back to HMAC.
      const badSig = { ...signed, signature: Buffer.alloc(64, 1).toString("base64") };
      assert.equal(
        verifyReviewReceipt(badSig, hmacKey, HEAD, { expectedKey: identity.publicKey }).ok,
        false,
      );

      // Wrong public key fails.
      assert.equal(
        verifyReviewReceipt(signed, null, HEAD, { expectedKey: other.publicKey }).ok,
        false,
      );

      // Missing embedded public key fails.
      const noPub = { ...signed, public_key: undefined };
      assert.equal(
        verifyReviewReceipt(noPub, null, HEAD, { expectedKey: identity.publicKey }).ok,
        false,
      );

      // Old HMAC receipts still verify as before.
      const legacyHmac = signReviewReceipt(buildReviewReceipt(makeInput()), hmacKey);
      assert.equal(verifyReviewReceipt(legacyHmac, hmacKey, HEAD).ok, true);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("verifyReviewReceiptFile offline on a second machine", () => {
  it("verifies an Ed25519 receipt file offline with only the public key and refuses unpinned keys", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rr-file-offline-"));
    try {
      const signerHome = join(dir, "signer");
      const verifierHome = join(dir, "verifier");
      const repo = join(dir, "repo");
      mkdirSync(verifierHome, { recursive: true });
      mkdirSync(repo, { recursive: true });
      const git = (...args: string[]) => execFileSync("git", args, { cwd: repo, encoding: "utf8" });
      git("init", "-q");
      git("config", "core.hooksPath", join(dir, "no-hooks"));
      git(
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@e",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--allow-empty",
        "-qm",
        "init",
      );
      const head = git("rev-parse", "HEAD").trim();

      const { identity } = loadOrCreateIdentity(signerHome);
      const signed = signReviewReceiptEd25519(buildReviewReceipt(makeInput(head)), {
        identityDir: signerHome,
      });
      writeFileSync(join(repo, ".kit-review-receipt.json"), JSON.stringify(signed));

      // No gh calls allowed in offline mode; verifierHome has NO keys at all.
      const noGh = (cmd: string, args: string[], cwd: string) => {
        if (cmd === "git") return execFileSync(cmd, args, { cwd, encoding: "utf8" });
        throw new Error(`offline verify must not call ${cmd}`);
      };

      const unpinned = await verifyReviewReceiptFile(repo, undefined, noGh, {
        offline: true,
        keyDir: verifierHome,
      });
      assert.equal(unpinned.ok, false);
      assert.equal(unpinned.status, "unverified-authenticity");

      const ok = await verifyReviewReceiptFile(repo, undefined, noGh, {
        offline: true,
        keyDir: verifierHome,
        expectedKey: identity.publicKey,
      });
      assert.equal(ok.ok, true);
      assert.equal(ok.status, "ok");

      const fp = ed25519Fingerprint(identity.publicKey);
      await pinEd25519Fingerprint(fp, verifierHome);
      const okPinned = await verifyReviewReceiptFile(repo, undefined, noGh, {
        offline: true,
        keyDir: verifierHome,
      });
      assert.equal(okPinned.ok, true);
    } finally {
      rmTemp(dir);
    }
  });
});
