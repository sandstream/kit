import { expect, test } from "claude-code/testing";

import { ago } from "../hooks/register";

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const NOW = 1_800_000_000_000;

test("an age under an hour is in minutes", () => {
  expect(ago(NOW - 20_000, NOW)).toBe("just now");
  expect(ago(NOW - 5 * MIN, NOW)).toBe("5 min ago");
  expect(ago(NOW - 59 * MIN, NOW)).toBe("59 min ago");
});

test("an age under a day is in hours", () => {
  expect(ago(NOW - 60 * MIN, NOW)).toBe("1 h ago");
  expect(ago(NOW - 5 * HOUR, NOW)).toBe("5 h ago");
  expect(ago(NOW - 23 * HOUR, NOW)).toBe("23 h ago");
});

test("an age of a day or more is in days, never in thousands of minutes", () => {
  expect(ago(NOW - 24 * HOUR, NOW)).toBe("1 day ago");
  expect(ago(NOW - 6976 * MIN, NOW)).toBe("5 days ago");
  expect(ago(NOW - 7 * DAY, NOW)).toBe("7 days ago");
  expect(ago(NOW - 30 * DAY, NOW)).toBe("30 days ago");
});
