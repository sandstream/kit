/** A key rotation must not lock this computer's review history, and a stranger's key still fails. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519Fingerprint, pinEd25519Fingerprint } from "./check-attestation.js";
import { loadOrCreateIdentity, rotateIdentity } from "./identity.js";
import {
  persistHistory,
  readFailedReviewRuns,
  readHistory,
  REVIEW_RECEIPT_HISTORY_FILE,
} from "./review-receipt-history-io.js";
import { selectPendingReceipt } from "./review-receipt-pending.js";
import {
  buildReviewReceipt,
  signReviewReceiptEd25519,
  type SignedReviewReceipt,
} from "./review-receipt.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const HEAD = "a".repeat(40);
const KEY = Buffer.alloc(32, 1);
const COMMAND = "kit review --receipt";

function signed(identityDir: string, run: string, exitCode: number): SignedReviewReceipt {
  const receipt = buildReviewReceipt({
    repo: "o/r",
    pr: 7,
    localHead: HEAD,
    remoteHead: HEAD,
    baseBranch: "main",
    baseHead: HEAD,
    policyBranch: "main",
    policyHead: HEAD,
    runId: run.repeat(32),
    createdAt: "2027-01-01T12:00:00.000Z",
    gate: { command: COMMAND, exitCode, stdout: "", stderr: "" },
    checks: [],
    threads: [],
    changedPaths: [],
    protectedPaths: [],
  });
  return signReviewReceiptEd25519(receipt, { identityDir });
}

/** Put a line in the history the way something other than kit would. */
function addLine(repo: string, line: string): void {
  appendFileSync(join(repo, REVIEW_RECEIPT_HISTORY_FILE), line + "\n");
}

/** A repository and a key folder whose first key is pinned. */
async function withPinnedKey(run: (repo: string, keys: string, root: string) => unknown) {
  const root = mkdtempSync(join(tmpdir(), "kit-own-keys-"));
  const [repo, keys] = [join(root, "repo"), join(root, "keys")];
  for (const dir of [repo, keys]) mkdirSync(dir);
  execFileSync("git", ["init", "-q", repo]);
  const before = { ...process.env };
  process.env.KIT_IDENTITY_DIR = keys;
  process.env.KIT_AUDIT_ANCHOR_DIR = keys;
  try {
    const { identity } = loadOrCreateIdentity(keys);
    await pinEd25519Fingerprint(ed25519Fingerprint(identity.publicKey), keys);
    await run(repo, keys, root);
  } finally {
    for (const name of ["KIT_IDENTITY_DIR", "KIT_AUDIT_ANCHOR_DIR"]) {
      if (before[name] === undefined) delete process.env[name];
      else process.env[name] = before[name];
    }
    rmTemp(root);
  }
}

describe("review history and the computer's own keys", () => {
  it("keeps working after a key rotation, and counts the failures on both sides of it", () =>
    withPinnedKey(async (repo, keys) => {
      persistHistory(repo, signed(keys, "1", 1), KEY);
      rotateIdentity(keys);
      persistHistory(repo, signed(keys, "2", 1), KEY);
      persistHistory(repo, signed(keys, "3", 0), KEY);
      assert.equal(readHistory(repo, KEY).length, 2);
      assert.equal(await readFailedReviewRuns(repo, HEAD, COMMAND), 2);
    }));

  it("recovers a pending review signed by the key after the pinned one", () =>
    withPinnedKey((_repo, keys) => {
      rotateIdentity(keys);
      const pending = signed(keys, "4", 1);
      const found = selectPendingReceipt(JSON.stringify(pending), [], KEY, pending.run_id);
      assert.equal(found.signature, pending.signature);
    }));

  it("still refuses a record signed by a key this computer never had", () =>
    withPinnedKey((repo, keys, root) => {
      persistHistory(repo, signed(keys, "1", 1), KEY);
      const stranger = signed(join(root, "stranger"), "5", 1);
      const line = JSON.stringify(stranger);
      assert.throws(() => selectPendingReceipt(line, [], KEY, stranger.run_id), /invalid/);
      addLine(repo, line);
      assert.throws(() => readHistory(repo, KEY), /incomplete or invalid/);
    }));

  it("still refuses a changed record signed by one of its own keys", () =>
    withPinnedKey((repo, keys) => {
      rotateIdentity(keys);
      const changed = signed(keys, "6", 1);
      changed.gate.exit_code = 0;
      addLine(repo, JSON.stringify(changed));
      assert.throws(() => readHistory(repo, KEY), /incomplete or invalid/);
    }));
});
