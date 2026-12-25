#!/usr/bin/env node
// Weekly upstream watch: observe every entry in contracts/upstream-watch.json, classify it
// against its baseline (src/upstream-watch.ts), print a markdown report.
//
//   node scripts/upstream-watch.mjs [--json] [--write-baseline [--only=<id prefix>[,…]]] > report.md
//
// --apply[=<manifest>] makes the scanner bumps itself (src/upstream-bump.ts): every scanner row whose
// cooled version is newer than its pin moves in .kit.toml, mise.toml, the workflows' pip installs, the
// contract and the prose that names the version, the publish times are recorded as --record-pins
// records them, and one changelog fragment, changes/scanner-bumps-<date>.md, lists the bumps. A row it
// cannot bump blind (a checksum, vendored rule data, a major step, no publish time) is skipped and
// named. The manifest (default upstream-bumps.json, never committed) lists the changed files and the
// pull request text for scripts/upstream-bump-pr.mjs; `bumped=<n>` goes to $GITHUB_OUTPUT.
// Every run also asks OSV about each pinned scanner version (src/upstream-advisory-bump.ts): the report
// ends with what it lists and with the pins it could not check. A first fix inside the cooling period
// that OSV gives a waiver for goes into --apply before the ordinary bumps. `advisories=<n>` and
// `urgent=<n>` (waived first fixes) go to $GITHUB_OUTPUT; the daily run acts only on those.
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
import { appendFileSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, posix, resolve } from "node:path";
import { limitFrom, supplyChainConfig } from "../dist/triage-cooling.js";
import {
  planAdvisoryBumps,
  renderAdvisories,
  withAdvisoryBumps,
} from "../dist/upstream-advisory-bump.js";
import {
  applyBump,
  pinTimes,
  planBumps,
  PROSE_FILES,
  renderFragment,
  renderSummary,
  TOML_FILES,
} from "../dist/upstream-bump.js";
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

const ROOT = join(import.meta.dirname, "..");
const CONTRACT = join(ROOT, "contracts", "upstream-watch.json");
const PIN_TIMES = join(ROOT, "contracts", "upstream-pin-published.json");
const args = process.argv.slice(2);
const writeBaseline = args.includes("--write-baseline");
const asJson = args.includes("--json");
const recordPins = args.includes("--record-pins");
const applyArg = args.find((a) => a === "--apply" || a.startsWith("--apply="));
const manifestPath = resolve(applyArg?.slice("--apply=".length) || "upstream-bumps.json");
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

const advisoryPlan = await planAdvisoryBumps({
  entries: contract.entries,
  results,
  limit,
  now: cooling.now,
  query: osvQuery(postJson),
});
const report = asJson
  ? renderJson(results, today)
  : `${renderReport(results, today)}\n${renderAdvisories(advisoryPlan)}`;
process.stdout.write(report);

const advisories = advisoryPlan.rows.length;
const attention = needsAttention(results).length + advisories;
process.stderr.write(`${advisories} pinned scanner(s) with an advisory\n`);
process.stderr.write(`${attention} of ${results.length} upstream(s) need a look\n`);
if (process.env.GITHUB_OUTPUT)
  appendFileSync(
    process.env.GITHUB_OUTPUT,
    `attention=${attention}\nadvisories=${advisories}\nurgent=${advisoryPlan.bumps.length}\n`,
  );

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

/** The publish time the feed gave for the version an entry pins now. */
function observedTime(entry) {
  const observed = results.find((r) => r.id === entry.id)?.observed;
  return observed ? pinnedPublished(entry, observed) : undefined;
}

/**
 * Publish times of the versions pinned now, keyed `<id>@<pinned>`; old pins drop out. A pin inside the
 * cooling period gets a waiver only when OSV shows it is a first fix; every other waiver drops out.
 */
async function recordPinTimes() {
  const file = JSON.parse(readFileSync(PIN_TIMES, "utf8"));
  const { published, missing } = pinTimes(contract.entries, observedTime, file.published);
  for (const key of missing) process.stderr.write(`${key}: no publish time found, not recorded\n`);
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
  file.published = published;
  file.waivers = Object.fromEntries(Object.entries(waivers).sort(([a], [b]) => a.localeCompare(b)));
  writeFileSync(PIN_TIMES, JSON.stringify(file, null, 2) + "\n");
  process.stderr.write(`pin publish times written to ${PIN_TIMES}\n`);
}

/** A repository-relative POSIX path (the form git and the pull request use) on this disk. */
const onDisk = (rel) => join(ROOT, ...rel.split("/"));

/** The texts the bump rewrites: the mise tool tables, every workflow, and the prose files. */
function bumpableFiles() {
  const workflows = readdirSync(join(ROOT, ".github", "workflows"))
    .filter((f) => /\.ya?ml$/.test(f))
    .map((f) => posix.join(".github", "workflows", f));
  const names = [...TOML_FILES, ...workflows, ...PROSE_FILES];
  return Object.fromEntries(names.map((rel) => [rel, readFileSync(onDisk(rel), "utf8")]));
}

/** Apply each planned bump in turn; one that cannot be applied cleanly is skipped, not half-done. */
function applyAll(bumps, skipped) {
  let files = bumpableFiles();
  const original = files;
  let entries = contract.entries;
  const applied = [];
  for (const bump of bumps) {
    const next = applyBump(files, entries, bump);
    if ("error" in next) {
      skipped.push({ id: bump.id, reason: next.error });
      continue;
    }
    ({ files, entries } = next);
    applied.push(bump);
  }
  const changed = Object.keys(files).filter((rel) => files[rel] !== original[rel]);
  return { applied, files, entries, changed };
}

/** Write the bumps to the working tree and the manifest scripts/upstream-bump-pr.mjs reads. */
async function applyBumps() {
  const planned = withAdvisoryBumps(
    planBumps(contract.entries, results, limit, cooling.now),
    advisoryPlan.bumps,
  );
  const skipped = [...planned.skipped];
  const { applied, files, entries, changed } = applyAll(planned.bumps, skipped);
  const written = [];
  if (applied.length > 0) {
    for (const rel of changed) writeFileSync(onDisk(rel), files[rel]);
    contract.entries = entries;
    writeFileSync(CONTRACT, renderContract(contract));
    await recordPinTimes();
    const fragment = posix.join("changes", `scanner-bumps-${today}.md`);
    writeFileSync(onDisk(fragment), renderFragment(applied, limit, today));
    written.push(
      ...changed,
      "contracts/upstream-watch.json",
      "contracts/upstream-pin-published.json",
    );
    written.push(fragment);
  }
  const moves = applied.map((b) => `${b.tool} ${b.from} → ${b.to}`).join(", ");
  const manifest = {
    date: today,
    bumped: applied.length,
    files: written.sort(),
    title: `chore(security): scanner bumps from the upstream watch: ${moves}`.slice(0, 240),
    body: renderSummary(applied, skipped, limit, today),
    skipped,
  };
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
  for (const s of skipped) process.stderr.write(`not bumped: ${s.id}: ${s.reason}\n`);
  process.stderr.write(`${applied.length} scanner bump(s) applied${moves ? `: ${moves}` : ""}\n`);
  if (process.env.GITHUB_OUTPUT)
    appendFileSync(process.env.GITHUB_OUTPUT, `bumped=${applied.length}\n`);
}

if (writeBaseline) writeBaselines();
if (recordPins) await recordPinTimes();
if (applyArg) await applyBumps();
