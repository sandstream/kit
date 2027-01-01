/**
 * Swedish (`--lang sv`) copy dictionary for `kit review receipt-page` (Proof step 2c).
 *
 * Isolated in its own locale file so kit's own CLI surface remains strictly English
 * (enforced by `src/english-only.test.ts`).
 */
import type { ReceiptPageCopy } from "./review-receipt-page.js";

export const SV_RECEIPT_PAGE_COPY: ReceiptPageCopy = {
  title: "Kontrollkvitto för pull request",
  repo: "Arkiv",
  pr: "Pull request",
  commit: "Commit",
  createdAt: "Skapat",
  signature: "Signatur",
  sigValid: "Äkta (signatur verifierad mot låst eller angiven publik nyckel)",
  sigUnverified: "Ej verifierad (signaturen stämmer, men signerarens nyckel är inte låst)",
  sigInvalid: "Ogiltig signatur (lita inte på detta kvitto)",
  sigUnchecked: "Signatur ej kontrollerad lokalt",
  notCheckedHeading: "Vad som INTE kontrollerades",
  notCheckedMissing:
    "Det här kvittot saknar uppgifter om vad som inte kontrollerades (skapat av en äldre version av kit).",
  interrupted: "Granskningen avbröts. Resultatet är inte fullständigt.",
  gateOnly: "Bara kits egen kontroll kördes. Pull requesten granskades inte.",
  notCheckedNone: "Inga luckor registrerades i de fem faktakontrollerna.",
  gapLabel: "Kontrollerades inte",
  unobservableLabel: "Kunde inte avläsas",
  checkedHeading: "Vad som kontrollerades",
  localGate: "Lokal granskningskontroll",
  passed: "Godkänd",
  failed: "Underkänd",
  ciChecks: "CI-kontroller",
  ciSummary: (pass, fail, skipped) =>
    `${pass} godkända, ${fail} misslyckade, ${skipped} överhoppade/övriga`,
  protectedFiles: "Skyddade filer ändrade",
  openThreads: "Öppna granskningstrådar",
  limitsHeading: "Begränsningar",
  limitsBody: [
    "Ett kvitto signerat med en privat nyckel i en fil på datorn visar vad kit registrerade där, inte att ingen med samma användarkonto har ändrat det.",
    "Godkända kontroller visar vad som kördes. De bevisar inte att koden är felfri.",
  ],
  categories: {
    "skipped-checks": "Överhoppade kontroller",
    "missing-tools": "Saknade verktyg",
    "platforms-not-run": "Plattformar som inte kördes",
    "gate-without-fresh-proof": "Spärr utan färskt bevis",
    "no-human-review": "Ingen mänsklig granskning",
  },
};
