/**
 * Which Ed25519 keys may have signed this computer's own review records.
 *
 * The pin answers "is this receipt from the key I expect?" and never moves by itself. The review
 * history and a pending review ask something else: "did this computer write this?" After a key
 * rotation the answer is still yes for records signed by the key before and by the key after, so
 * both are accepted there. Without that, one failed review after a rotation locked every later one.
 */
import { ed25519Fingerprint, readPinnedEd25519FingerprintSync } from "./check-attestation.js";
import { localPublicKeys } from "./identity.js";
import {
  verifyReviewReceipt,
  type SignedReviewReceipt,
  type VerifyReviewReceiptResult,
} from "./review-receipt.js";

export type OwnReceiptVerifier = (
  receipt: SignedReviewReceipt,
  options?: { allowLegacy?: boolean },
) => VerifyReviewReceiptResult;

/** A verifier for records this computer wrote: the pinned key, the current key and archived keys. */
export function ownReceiptVerifier(key: Buffer | null): OwnReceiptVerifier {
  const dir = process.env.KIT_IDENTITY_DIR || process.env.KIT_AUDIT_ANCHOR_DIR || undefined;
  const pinned = readPinnedEd25519FingerprintSync(dir);
  const own = new Set([...localPublicKeys(dir).values()].map((pem) => ed25519Fingerprint(pem)));
  return (receipt, options = {}) => {
    const verify = (pinnedFingerprint: string | null) =>
      verifyReviewReceipt(receipt, key, receipt.head, { ...options, pinnedFingerprint });
    const result = verify(pinned);
    // The fingerprint comes from the receipt's own key; the second pass checks its signature too.
    if (result.ok || !result.fingerprint || !own.has(result.fingerprint)) return result;
    return verify(result.fingerprint);
  };
}
