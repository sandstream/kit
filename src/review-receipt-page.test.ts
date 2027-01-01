import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildReviewReceipt,
  signReviewReceiptEd25519,
  verifyReviewReceipt,
} from "./review-receipt.js";
import { ed25519Fingerprint } from "./check-attestation.js";
import { renderReviewReceiptPage } from "./review-receipt-page.js";
import { SV_RECEIPT_PAGE_COPY } from "./review-receipt-page-sv.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const HEAD = "a".repeat(40);
const BASE = "b".repeat(40);

function sampleSignedReceipt(idDir: string) {
  const receipt = buildReviewReceipt({
    repo: "sandstream/kit",
    pr: 42,
    localHead: HEAD,
    remoteHead: HEAD,
    baseBranch: "main",
    baseHead: BASE,
    policyBranch: "main",
    policyHead: BASE,
    createdAt: "2027-01-01T12:00:00.000Z",
    gate: { command: "kit review --receipt", exitCode: 0, stdout: "", stderr: "" },
    checks: [
      { name: "linux shard 1/6", status: "COMPLETED", conclusion: "SUCCESS", url: "" },
      { name: "windows shard 1/8", status: "COMPLETED", conclusion: "SKIPPED", url: "" },
    ],
    threads: [],
    changedPaths: ["src/a.ts"],
    protectedPaths: [],
    notChecked: [
      {
        category: "skipped-checks",
        kind: "gap",
        subject: "windows shard 1/8",
        detail: 'CI check "windows shard 1/8" was skipped',
      },
      {
        category: "no-human-review",
        kind: "gap",
        subject: "human-approval",
        detail: "No human approval is recorded on this pull request",
      },
    ],
  });
  return signReviewReceiptEd25519(receipt, { identityDir: idDir });
}

describe("renderReviewReceiptPage (step 2c)", () => {
  it("renders a readable Swedish and English page highlighting what was NOT checked", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-receipt-page-"));
    try {
      const signed = sampleSignedReceipt(dir);
      const fp = ed25519Fingerprint(signed.public_key!);
      const verified = verifyReviewReceipt(signed, null, HEAD, { pinnedFingerprint: fp });

      const svMd = renderReviewReceiptPage(signed, {
        lang: "sv",
        format: "md",
        verification: verified,
      });
      assert.ok(svMd.includes(SV_RECEIPT_PAGE_COPY.notCheckedHeading));
      assert.ok(svMd.includes(SV_RECEIPT_PAGE_COPY.categories["skipped-checks"]));
      assert.ok(svMd.includes(SV_RECEIPT_PAGE_COPY.categories["no-human-review"]));
      assert.ok(svMd.includes(SV_RECEIPT_PAGE_COPY.sigValid));
      assert.ok(svMd.includes(SV_RECEIPT_PAGE_COPY.limitsHeading));

      const enMd = renderReviewReceiptPage(signed, {
        lang: "en",
        format: "md",
        verification: verified,
      });
      assert.match(enMd, /What was NOT checked/);
      assert.match(enMd, /Skipped checks/);
      assert.match(enMd, /No human review/);
      assert.match(enMd, /Valid/);
      assert.match(enMd, /Limits/);

      const svHtml = renderReviewReceiptPage(signed, {
        lang: "sv",
        format: "html",
        verification: { ok: false, status: "unverified-authenticity", reason: "unpinned" },
      });
      assert.match(svHtml, /^<!DOCTYPE html>/i);
      assert.match(svHtml, /lang="sv"/);
      assert.ok(svHtml.includes(SV_RECEIPT_PAGE_COPY.sigUnverified));
      assert.ok(svHtml.includes(SV_RECEIPT_PAGE_COPY.notCheckedHeading));
      assert.doesNotMatch(svHtml, /https?:\/\/fonts\.|cdn\./i);
    } finally {
      rmTemp(dir);
    }
  });

  it("escapes HTML in untrusted receipt fields and warns when an older receipt lacks not_checked", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-receipt-page-esc-"));
    try {
      const signed = sampleSignedReceipt(dir);
      const legacy = { ...signed, not_checked: undefined, repo: "org/<script>alert(1)</script>" };
      const html = renderReviewReceiptPage(legacy, { lang: "en", format: "html" });
      assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
      assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
      assert.match(html, /does not include a/i);
    } finally {
      rmTemp(dir);
    }
  });

  it("says first when the review was interrupted or only the gate ran, in both languages", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-receipt-page-run-"));
    try {
      const clean = { ...sampleSignedReceipt(dir), not_checked: [] };
      const broken = { ...clean, run_status: "interrupted" as const, gate_only: true };
      for (const format of ["md", "html"] as const) {
        const en = renderReviewReceiptPage(broken, { lang: "en", format });
        assert.match(en, /review was interrupted[\s\S]*Only kit(?:'|&#39;)s own gate ran/);
        assert.doesNotMatch(en, /No gaps were recorded/);
        const sv = renderReviewReceiptPage(broken, { lang: "sv", format });
        assert.ok(sv.includes(SV_RECEIPT_PAGE_COPY.interrupted));
        assert.ok(sv.includes(SV_RECEIPT_PAGE_COPY.gateOnly));
        const fine = renderReviewReceiptPage(clean, { lang: "en", format });
        assert.match(fine, /No gaps were recorded/);
        assert.doesNotMatch(fine, /interrupted/);
      }
    } finally {
      rmTemp(dir);
    }
  });
});
