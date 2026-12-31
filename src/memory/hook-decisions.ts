/** The shared-decision part of the session-start brief: what is shown, and how far it is reviewed. */
import { safeCell } from "./hook-recall.js";
import { changedReviewed, formatAge, recallSafeShared, type SharedEntry } from "./shared.js";
import { originMark } from "./share-origin.js";
import { REVIEW_UNKNOWN, reviewedTier } from "./share-review.js";

const SHOWN = 3;

function decisionLine(d: SharedEntry): string {
  const age = formatAge(d.ts);
  const text = `[${safeCell(d.kind)}] ${safeCell(d.area)}: ${safeCell(d.title)}`;
  return `  · ${text}${originMark(d)}${age ? ` (${age})` : ""}`;
}

export function decisionLines(root: string, decisions: SharedEntry[]): string[] {
  const lines: string[] = [];
  if (decisions.length) {
    const known = reviewedTier(root).known;
    lines.push(
      `Curated team decisions (shared memory, active${known ? "" : `; ${REVIEW_UNKNOWN}`}):`,
      ...decisions.slice(0, SHOWN).map(decisionLine),
    );
  }
  const changed = recallSafeShared(root, changedReviewed(root));
  if (changed.length) {
    lines.push(
      `Reviewed decisions changed or removed in this checkout, as they were reviewed (${changed.length}):`,
      ...changed.slice(0, SHOWN).map(decisionLine),
    );
  }
  return lines;
}
