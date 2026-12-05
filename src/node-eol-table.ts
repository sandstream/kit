/**
 * A checked-in copy of the Node.js end-of-life dates, so `kit check`'s `runtime: node` row (and
 * `kit init`, which stops on that row) can fail an end-of-life major on a machine with no upstream
 * cache. The live source is the nodejs/Release `schedule.json`, which `kit upstream check` caches;
 * the row reads the cache when it is fresh and this table otherwise, and never opens a socket.
 *
 * The dates are the `end` of each `vN` entry of that file, read as data at the commit below. Only
 * integer majors are kept (the `v0.x` lines are not a major `lineOf` can name). A major the table
 * does not list stays unverified, never supported.
 *
 * `contracts/upstream-watch-copies.json` row `runtime/node-release-schedule` pins the file's blob id, and
 * `scripts/upstream-watch.mjs` reports when upstream has moved past it; `node-eol-table.test.ts`
 * holds the row's pin and `NODE_EOL_SOURCE` equal. Refresh both together from the new file.
 */
import type { LineEnd } from "./upstream-runtimes.js";

export const NODE_EOL_SOURCE = {
  repo: "nodejs/Release",
  path: "schedule.json",
  commit: "6065a837c0c151577f449c666fec019069ffba77",
  blob: "63ec0e3eb9894168dac7b7dc55163f99cc3a520f",
  /** The blob id as the upstream-watch row writes it. */
  pinned: "blob-63ec0e3eb989",
} as const;

/** Major → the date its line stops getting fixes, as `schedule.json` writes it. */
export const NODE_EOL: Readonly<Record<string, string>> = {
  "4": "2018-04-30",
  "5": "2016-06-30",
  "6": "2019-04-30",
  "7": "2017-06-30",
  "8": "2019-12-31",
  "9": "2018-06-30",
  "10": "2021-04-30",
  "11": "2019-06-01",
  "12": "2022-04-30",
  "13": "2020-06-01",
  "14": "2023-04-30",
  "15": "2021-06-01",
  "16": "2023-09-11",
  "17": "2022-06-01",
  "18": "2025-04-30",
  "19": "2023-06-01",
  "20": "2026-04-30",
  "21": "2024-06-01",
  "22": "2027-04-30",
  "23": "2025-06-01",
  "24": "2028-04-30",
  "25": "2026-06-01",
  "26": "2029-04-30",
  "27": "2030-04-30",
};

/** Whether the installed Node's major is past its end by the pinned table, or null when unlisted. */
export function pinnedNodeLineEnd(installed: string, nowMs: number): LineEnd | null {
  const major = installed.split(".")[0];
  const end = Object.hasOwn(NODE_EOL, major) ? NODE_EOL[major] : undefined;
  return end === undefined ? null : { ended: Date.parse(end) < nowMs, end };
}
