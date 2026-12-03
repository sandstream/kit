#!/usr/bin/env node
// Weekly upstream watch: observe every entry in contracts/upstream-watch.json, classify it
// against its baseline (src/upstream-watch.ts), print a markdown report.
//
//   node scripts/upstream-watch.mjs [--json] [--write-baseline [--only=<id prefix>[,…]]] > report.md
//
// --record-pins writes each pinned version's publish time to the row's `pinned_published`, and
// touches no baseline. Run it in the PR that moves a pin: src/scanner-pin-cooling.test.ts fails
// while the pinned version is inside the cooling period.
// --json prints the same rows as JSON instead of markdown. Every pinned row with a release feed
// names the newest version outside the cooling period (`cooled`), by `kit triage`'s rule and
// limit; a scanner bump takes its version from there.
// --write-baseline records today's observations as the reviewed state. Run it in a PR,
// after reading what changed; never from the scheduled workflow. --only limits it to the
// entries whose id starts with one of the prefixes, so adding rows does not also accept
// every other row's drift.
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

const CONTRACT = join(import.meta.dirname, "..", "contracts", "upstream-watch.json");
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

const contract = JSON.parse(readFileSync(CONTRACT, "utf8"));
const today = new Date().toISOString().slice(0, 10);
// The limit kit triage applies in this repo: [supply_chain] min_release_age_days, else 14.
const limit = limitFrom(await supplyChainConfig(join(import.meta.dirname, "..")), process.env);
const cooling = { limit, now: Date.now() };
const results = [];
for (const entry of contract.entries) {
  try {
    results.push(evaluate(entry, await observe(entry.source, fetchJson), undefined, cooling));
  } catch (error) {
    results.push(evaluate(entry, null, error instanceof Error ? error.message : String(error)));
  }
}

const report = asJson ? renderJson(results, today) : renderReport(results, today);
process.stdout.write(report);

const attention = needsAttention(results).length;
process.stderr.write(`${attention} of ${results.length} upstream(s) need a look\n`);
if (process.env.GITHUB_OUTPUT)
  appendFileSync(process.env.GITHUB_OUTPUT, `attention=${attention}\n`);

if (writeBaseline) {
  for (const entry of contract.entries) {
    if (only && !only.some((prefix) => entry.id.startsWith(prefix))) continue;
    const result = results.find((r) => r.id === entry.id);
    // A failed lookup or a dead upstream is never written as reviewed.
    if (!result?.observed || result.state === "dead") continue;
    entry.baseline = { version: result.observed.version, observedAt: today };
  }
}

if (recordPins) {
  for (const entry of contract.entries) {
    const observed = results.find((r) => r.id === entry.id)?.observed;
    const at = observed && pinnedPublished(entry, observed);
    // A lookup that failed, or a feed that does not list the pinned version, keeps the old value.
    if (at) entry.pinned_published = at;
    else if (entry.pinned && entry.pinned !== "latest")
      process.stderr.write(`${entry.id}: no publish time for ${entry.pinned}, left as it was\n`);
  }
}

if (writeBaseline || recordPins) {
  writeFileSync(CONTRACT, JSON.stringify(contract, null, 2) + "\n");
  process.stderr.write(`contract written to ${CONTRACT}\n`);
}
