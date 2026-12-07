/**
 * The `[review]` section of `.kit.toml`: opt-in thresholds for `kit scope`. Each number is a
 * person's, not kit's. Unset, `kit scope` only reports; set, a value over it fails the run and
 * routes the branch to a person. `flag_faked_calls` is a switch, not a number: set, any network
 * call replaced by a random pick fails the run. kit measures; whether the growth is wanted is theirs to judge.
 */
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
    /** true: a network call replaced by a random pick (a possible stub) fails the run. */
    flag_faked_calls: z.boolean().optional(),
  })
  .passthrough()
  .optional();

export type ReviewConfig = NonNullable<z.infer<typeof ReviewSchema>>;

export interface ScopeExceeded {
  key: "max_growth" | "max_new_files" | "max_test_share" | "flag_faked_calls";
  value: number;
  max: number;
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
  return over;
}
