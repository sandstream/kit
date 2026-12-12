#!/usr/bin/env node
// Weekly upstream watch: observe every entry in contracts/upstream-watch.json, classify it
// against its baseline (src/upstream-watch.ts), print a markdown report.
//
//   node scripts/upstream-watch.mjs [--json] [--write-baseline [--only=<id prefix>[,…]]] > report.md
//
// --record-pins writes each pinned version's publish time to contracts/upstream-pin-published.json,
// keyed `<id>@<pinned>`, and touches no baseline. Run it in the PR that moves a pin: src/scanner-pin-cooling.test.ts fails
// while the pinned version is inside the cooling period, unless OSV shows the pin is the first release
// that fixes an advisory against the previous pin: then it also writes a waiver for that pin
// (src/scanner-pin-waiver.ts). A failed OSV lookup writes no waiver.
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
  renderContract,
  renderJson,
  renderReport,
} from "../dist/upstream-watch.js";
import { osvQuery, recordWaivers } from "../dist/scanner-pin-waiver.js";

const CONTRACT = join(import.meta.dirname, "..", "contracts", "upstream-watch.json");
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

/** An OSV query; any failure is null, which never creates a waiver. */
async function postJson(url, body) {
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "sandstream-kit-upstream-watch",
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(60_000),
    });
    return res.ok ? await res.json() : null;
  } catch {
    return null;
  }
}

const contract = JSON.parse(readFileSync(CONTRACT, "utf8"));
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
for (const entry of contract.entries) results.push(await observeEntry(entry));

const report = asJson ? renderJson(results, today) : renderReport(results, today);
process.stdout.write(report);

const attention = needsAttention(results).length;
process.stderr.write(`${attention} of ${results.length} upstream(s) need a look\n`);
if (process.env.GITHUB_OUTPUT)
  appendFileSync(process.env.GITHUB_OUTPUT, `attention=${attention}\n`);

function writeBaselines() {
  for (const entry of contract.entries) {
    if (only && !only.some((prefix) => entry.id.startsWith(prefix))) continue;
    const result = results.find((r) => r.id === entry.id);
    // A failed lookup or a dead upstream is never written as reviewed.
    if (!result?.observed || result.state === "dead") continue;
    entry.baseline = { version: result.observed.version, observedAt: today };
  }
  writeFileSync(CONTRACT, renderContract(contract));
  process.stderr.write(`baseline written to ${CONTRACT}\n`);
}

/**
 * Publish times of the versions pinned now, keyed `<id>@<pinned>`; old pins drop out. A pin inside the
 * cooling period gets a waiver only when OSV shows it is a first fix; every other waiver drops out.
 */
async function recordPinTimes() {
  const file = JSON.parse(readFileSync(PIN_TIMES, "utf8"));
  const published = {};
  for (const entry of contract.entries) {
    if (!entry.pinned || entry.pinned === "latest" || entry.source.kind === "github-file") continue;
    const key = `${entry.id}@${entry.pinned}`;
    const observed = results.find((r) => r.id === entry.id)?.observed;
    // A failed lookup, or a feed that does not list the pinned version, keeps a recorded value.
    const at = (observed && pinnedPublished(entry, observed)) ?? file.published[key];
    if (at) published[key] = at;
    else process.stderr.write(`${key}: no publish time found, not recorded\n`);
  }
  const { waivers, notes } = await recordWaivers({
    entries: contract.entries,
    before: { published: file.published, waivers: file.waivers ?? {} },
    published,
    versions: (id) => Object.keys(results.find((r) => r.id === id)?.observed?.published ?? {}),
    limit,
    now: cooling.now,
    query: osvQuery(postJson),
  });
  for (const note of notes) process.stderr.write(`${note}\n`);
  const sorted = (record) =>
    Object.fromEntries(Object.entries(record).sort(([a], [b]) => a.localeCompare(b)));
  file.published = sorted(published);
  file.waivers = sorted(waivers);
  writeFileSync(PIN_TIMES, JSON.stringify(file, null, 2) + "\n");
  process.stderr.write(`pin publish times written to ${PIN_TIMES}\n`);
}

if (writeBaseline) writeBaselines();
if (recordPins) await recordPinTimes();
