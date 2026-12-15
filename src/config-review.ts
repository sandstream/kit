/**
 * The `[review]` section of `.kit.toml`: opt-in thresholds for `kit scope`. Each number is a
 * person's, not kit's. Unset, `kit scope` only reports; set, a value over it fails the run and
 * routes the branch to a person. `flag_faked_calls` is a switch, not a number: set, any network
 * call replaced by a random pick fails the run; `flag_test_oracle` likewise for a test-oracle change. kit measures; whether the growth is wanted is theirs to judge.
 */
import { parse } from "smol-toml";
import { z } from "zod";

import type { ScopeReport } from "./scope.js";

export const ReviewSchema = z
  .object({
    /** Lines changed now ÷ lines changed at the start commit. */
    max_growth: z.number().positive().optional(),
    /** Files touched outside the start commit's file set (new and existing, tests included). */
    max_new_files: z.number().int().nonnegative().optional(),
    /** Test lines added ÷ all lines added, from 0 to 1. */
    max_test_share: z.number().min(0).max(1).optional(),
    /**
     * `kit review gate`: a pull request whose head is more than this many commits behind the
     * default branch holds until it is updated. Read from the default branch's .kit.toml.
     */
    max_behind: z.number().int().nonnegative().optional(),
    /** true: a network call replaced by a random pick (a possible stub) fails the run. */
    flag_faked_calls: z.boolean().optional(),
    /** true: a test-oracle change (assertions lost, constant assertion, skip, collection) fails the run. */
    flag_test_oracle: z.boolean().optional(),
    /** true: a check setting the branch loosened (strict types off, a .kit.toml limit raised) fails the run. */
    flag_loosened: z.boolean().optional(),
  })
  .passthrough()
  .optional();

/**
 * `[review] max_behind` from the text of a .kit.toml, or undefined when it is unset. A file that
 * does not parse, or a value that is not a whole number of 0 or more, throws: the gate reads that
 * as unread, never as unset.
 */
export function maxBehindFromToml(text: string): number | undefined {
  const review = (parse(text) as { review?: unknown }).review;
  if (review === undefined) return undefined;
  const parsed = ReviewSchema.parse(review);
  return parsed?.max_behind;
}

export type ReviewConfig = NonNullable<z.infer<typeof ReviewSchema>>;

export interface ScopeExceeded {
  key:
    | "max_growth"
    | "max_new_files"
    | "max_test_share"
    | "flag_faked_calls"
    | "flag_test_oracle"
    | "flag_loosened";
  value: number;
  max: number;
}

/**
 * True when `[review]` sets anything `kit scope` holds a branch to (`max_behind` is the review
 * gate's, not scope's). `kit scope --budget` passes with one line when this is false, so a hook or
 * CI step installed before a person chose a number never blocks.
 */
export function hasScopeThresholds(review?: ReviewConfig): boolean {
  if (!review) return false;
  const numbers = [review.max_growth, review.max_new_files, review.max_test_share];
  return (
    numbers.some((value) => typeof value === "number") ||
    review.flag_faked_calls === true ||
    review.flag_test_oracle === true ||
    review.flag_loosened === true
  );
}

/** The `[review]` switch for test-oracle changes. */
const ORACLE_SWITCH = "flag_test_oracle";

/**
 * `flag_loosened` is on when the head's .kit.toml sets it, or when this branch removed or turned it
 * off: a branch cannot switch off the ratchet that would report it switching the ratchet off.
 */
function loosenedSwitchOn(report: ScopeReport, review?: ReviewConfig): boolean {
  if (review?.flag_loosened === true) return true;
  return (report.loosened ?? []).some((l) => l.setting === "review.flag_loosened");
}

/** The thresholds the report is over, in a fixed order. A number that cannot be computed is not over. */
export function exceededThresholds(report: ScopeReport, review?: ReviewConfig): ScopeExceeded[] {
  const measured: [ScopeExceeded["key"], number | null][] = [
    ["max_growth", report.growth],
    ["max_new_files", report.outOfSet.count],
    ["max_test_share", report.testShare],
  ];
  const over: ScopeExceeded[] = [];
  for (const [key, value] of measured) {
    const max = review?.[key];
    if (typeof max === "number" && value !== null && value > max) over.push({ key, value, max });
  }
  const faked = report.fakedCalls.length;
  if (review?.flag_faked_calls === true && faked > 0)
    over.push({ key: "flag_faked_calls", value: faked, max: 0 });
  const oracle = report.testOracle.length;
  if (review?.flag_test_oracle === true && oracle > 0)
    over.push({ key: ORACLE_SWITCH, value: oracle, max: 0 });
  if (loosenedSwitchOn(report, review) && report.loosened.length > 0)
    over.push({ key: "flag_loosened", value: report.loosened.length, max: 0 });
  return over;
}
