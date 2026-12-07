/**
 * The order `kit memory pal list --limit` shows open items in, so a short list holds the ones that
 * matter most. A ledger can hold tens of thousands of scanner findings (one per row per worktree),
 * and a reader that takes the first N by age would show the oldest warnings, not the failures.
 *
 * The order uses only what every item already records. Items filed in the current project folder
 * come before items from other folders: a worktree or a scratch directory files the same scanner
 * rows again, and those copies would otherwise fill the list. Within each folder group: a conflict
 * first (two sessions disagree about it), then a failed check, then an item a person or a plan
 * added, then a warning, then the rest; the oldest comes first.
 */
import type { PendingAction } from "./pal.js";

/** The group of `item`: lower is shown first. Pure. */
export function palRank(item: PendingAction): number {
  if (item.state_conflict === 1) return 0;
  if (item.kind === "finding") {
    if (/: fail$/.test(item.title)) return 1;
    if (/: warn$/.test(item.title)) return 3;
    return 4;
  }
  return 2;
}

/** `items` in priority order for the project at `root`; a new array. Pure. */
export function palByPriority(items: readonly PendingAction[], root?: string): PendingAction[] {
  const here = (item: PendingAction): number =>
    root !== undefined && item.origin_root === root ? 0 : 1;
  return [...items].sort(
    (a, b) =>
      here(a) - here(b) ||
      palRank(a) - palRank(b) ||
      (a.created_at ?? "").localeCompare(b.created_at ?? "") ||
      a.id.localeCompare(b.id),
  );
}
