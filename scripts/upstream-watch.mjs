#!/usr/bin/env node
// Weekly upstream watch: observe every entry in contracts/upstream-watch.json and
// contracts/upstream-watch-copies.json, classify it
// against its baseline (src/upstream-watch.ts), print a markdown report.
//
//   node scripts/upstream-watch.mjs [--json] [--write-baseline [--only=<id prefix>[,…]]] > report.md
//
// --record-pins writes each pinned version's publish time to contracts/upstream-pin-published.json,
// keyed `<id>@<pinned>`, and touches no baseline. Run it in the PR that moves a pin: src/scanner-pin-cooling.test.ts fails
// while the pinned version is inside the cooling period.
// --json prints the same rows as JSON instead of markdown. Every pinned row with a release feed
// names the newest version outside the cooling period (`cooled`), by `kit triage`'s rule and
// limit; a scanner bump takes its version from there.
// --write-baseline records today's observations as the reviewed state. Run it in a PR,
// after reading what changed; never from the scheduled workflow. --only limits it to the
// entries whose id starts with one of the prefixes, so adding rows does not also accept
// every other row's drift.
// A `github-file` row with a `pinned` blob is a file kit keeps a copy of (the Node end-of-life
// table, src/node-eol-table.ts): it is reported `changed` until the copy and the pin move together.
// A blob has no publish time, so --record-pins skips those rows.
// Exit code is 0 unless the contract itself is unreadable: drift is reported, not failed on
// (see the module header for why it stays out of every verdict).
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { limitFrom, supplyChainConfig } from "../dist/triage-cooling.js";
import {
  evaluate,
  needsAttention,
  observe,
  pinnedPublished,
  renderJson,
  renderReport,
} from "../dist/upstream-watch.js";

const CONTRACTS = ["upstream-watch.json", "upstream-watch-copies.json"].map((name) =>
  join(import.meta.dirname, "..", "contracts", name),
);
const PIN_TIMES = join(import.meta.dirname, "..", "contracts", "upstream-pin-published.json");
const args = process.argv.slice(2);
const writeBaseline = args.includes("--write-baseline");
const asJson = args.includes("--json");
const recordPins = args.includes("--record-pins");
const only = args
  .find((a) => a.startsWith("--only="))
  ?.slice("--only=".length)
  .split(",")
  .filter(Boolean);

const token = process.env.GITHUB_TOKEN;

async function fetchJson(url) {
  const headers = { Accept: "application/json", "User-Agent": "sandstream-kit-upstream-watch" };
  if (token && url.startsWith("https://api.github.com/")) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(url, {
    headers,
    signal: AbortSignal.timeout(60_000),
    redirect: "follow",
  });
  if (!res.ok) throw new Error(`GET ${url} returned HTTP ${res.status}`);
  return res.json();
}

const contracts = CONTRACTS.map((path) => ({ path, doc: JSON.parse(readFileSync(path, "utf8")) }));
const entries = contracts.flatMap((c) => c.doc.entries);
const today = new Date().toISOString().slice(0, 10);
// The limit kit triage applies in this repo: [supply_chain] min_release_age_days, else 14.
const limit = limitFrom(await supplyChainConfig(join(import.meta.dirname, "..")), process.env);
const cooling = { limit, now: Date.now() };
async function observeEntry(entry) {
  try {
    return evaluate(entry, await observe(entry.source, fetchJson), undefined, cooling);
  } catch (error) {
    return evaluate(entry, null, error instanceof Error ? error.message : String(error));
  }
}

const results = [];
for (const entry of entries) results.push(await observeEntry(entry));

const report = asJson ? renderJson(results, today) : renderReport(results, today);
process.stdout.write(report);

const attention = needsAttention(results).length;
process.stderr.write(`${attention} of ${results.length} upstream(s) need a look\n`);
if (process.env.GITHUB_OUTPUT)
  appendFileSync(process.env.GITHUB_OUTPUT, `attention=${attention}\n`);

function writeBaselines() {
  for (const { path, doc } of contracts) {
    for (const entry of doc.entries) {
      if (only && !only.some((prefix) => entry.id.startsWith(prefix))) continue;
      const result = results.find((r) => r.id === entry.id);
      // A failed lookup or a dead upstream is never written as reviewed.
      if (!result?.observed || result.state === "dead") continue;
      entry.baseline = { version: result.observed.version, observedAt: today };
    }
    writeFileSync(path, JSON.stringify(doc, null, 2) + "\n");
    process.stderr.write(`baseline written to ${path}\n`);
  }
}

/** Publish times of the versions pinned now, keyed `<id>@<pinned>`; old pins drop out. */
function recordPinTimes() {
  const file = JSON.parse(readFileSync(PIN_TIMES, "utf8"));
  const published = {};
  for (const entry of entries) {
    if (!entry.pinned || entry.pinned === "latest" || entry.source.kind === "github-file") continue;
    const key = `${entry.id}@${entry.pinned}`;
    const observed = results.find((r) => r.id === entry.id)?.observed;
    // A failed lookup, or a feed that does not list the pinned version, keeps a recorded value.
    const at = (observed && pinnedPublished(entry, observed)) ?? file.published[key];
    if (at) published[key] = at;
    else process.stderr.write(`${key}: no publish time found, not recorded\n`);
  }
  file.published = Object.fromEntries(
    Object.entries(published).sort(([a], [b]) => a.localeCompare(b)),
  );
  writeFileSync(PIN_TIMES, JSON.stringify(file, null, 2) + "\n");
  process.stderr.write(`pin publish times written to ${PIN_TIMES}\n`);
}

if (writeBaseline) writeBaselines();
if (recordPins) recordPinTimes();
