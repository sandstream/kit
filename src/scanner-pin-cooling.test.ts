/**
 * A scanner pin may not move to a version inside its cooling period.
 *
 * kit#1271 pinned trufflehog 3.100.0 at 13.4 days old: the `kit triage` cooling rule would have
 * held it back, but nobody ran triage on it, and `.kit-triage.jsonl` receipts are not committed, so
 * CI had nothing to check. Now `contracts/upstream-pin-published.json` records the publish time of
 * each version `contracts/upstream-watch.json` pins, keyed `<id>@<pinned>` so a bump without a new
 * record has none (written by `scripts/upstream-watch.mjs --record-pins`), and this test holds two
 * things:
 *
 *   (a) every scanner pin in `.kit.toml`, `mise.toml`, the workflows and the vendored rule data
 *       (`src/gitleaks-rules.json`'s header) equals its row's `pinned`, so the recorded time is the
 *       time of the version CI actually installs, or kit actually ships;
 *   (b) the pinned version's recorded time is at least the cooling limit before now, by triage's own `ageDays` and
 *       `limitFrom` (14 days unless `[supply_chain] min_release_age_days` says otherwise).
 *
 * A pin inside the cooling period passes only with a well-formed waiver under the same key, which
 * `--record-pins` writes when OSV shows the pin is the first release that fixes an advisory against
 * the previous pin (`src/scanner-pin-waiver.ts`): a scanner's own security fix need not wait 14 days.
 *
 * (b) reads the wall clock. That is deliberate and safe because it is monotonic: an early pin fails
 * until it has cooled, then passes for good. Nothing that passes today can fail later.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ageDays, limitFrom, supplyChainConfig } from "./triage-cooling.js";
import type { WatchEntry } from "./upstream-watch.js";
import { waiverProblem, type WaivableEntry } from "./scanner-pin-waiver.js";

const ROOT = join(import.meta.dirname, "..");
const WORKFLOWS = join(ROOT, ".github", "workflows");
const FEEDS = new Set(["npm", "pypi", "github-release"]);
/** Scanner rule data generated from a pinned release (scripts/gitleaks-rules.mjs). */
const DATA_FILES = ["src/gitleaks-rules.json"];
/** Pinned tools that are not scanners kit delegates to, and why each is not watched. */
const NOT_SCANNERS = new Map([
  ["typescript", "the compiler kit builds with; package-lock.json pins it"],
  ["pipx", "the installer CI uses for the Python scanners"],
]);

interface PinSite {
  file: string;
  tool: string;
  version: string;
}

/** `"aqua:owner/tool" = "1.2.3"` lines of a mise `[tools]` table (`.kit.toml`, `mise.toml`). */
function tomlPins(file: string, text: string): PinSite[] {
  const line = /^"[a-z]+:(?:[^"/]+\/)?([^"/]+)"\s*=\s*"([^"]+)"/gm;
  return [...text.matchAll(line)].map((m) => ({ file, tool: m[1], version: m[2] }));
}

/** `pip install x==1.2.3` / `pipx install x==1.2.3`, and the `version:` of a trivy-action step. */
function workflowPins(file: string, text: string): PinSite[] {
  const pins = [...text.matchAll(/\bpipx? install (?:--user )?([A-Za-z0-9._-]+)==(\S+)/g)].map(
    (m) => ({ file, tool: m[1], version: m[2] }),
  );
  for (const step of text.split(/\n\s*- (?=name:|uses:)/)) {
    if (!/uses: aquasecurity\/trivy-action@/.test(step)) continue;
    const version = /\n\s+version: v?(\S+)/.exec(step)?.[1];
    pins.push({ file, tool: "trivy", version: version ?? "(unpinned)" });
  }
  return pins;
}

/**
 * Rule data vendored from a scanner's release (`src/gitleaks-rules.json`): the header's
 * `source.version` is the pin, and its tool is the file's name (`scanner/gitleaks-rules`).
 */
function dataFilePins(file: string, text: string): PinSite[] {
  const tool = /([^/\\]+)\.json$/.exec(file)?.[1] ?? file;
  let version = "(unreadable)";
  try {
    const source = (JSON.parse(text) as { source?: { version?: unknown } }).source;
    if (typeof source?.version === "string") version = source.version;
  } catch {
    // An unreadable header is reported as a mismatch below, never skipped.
  }
  return [{ file, tool, version }];
}

/** Every disagreement between a pin site and the contract, as one line each. */
function pinMismatches(sites: PinSite[], entries: WatchEntry[]): string[] {
  const problems: string[] = [];
  for (const site of sites) {
    if (NOT_SCANNERS.has(site.tool)) continue;
    const row = entries.find((e) => e.id === `scanner/${site.tool}`);
    if (row?.pinned !== site.version) {
      const want = row ? `the contract pins ${row.pinned ?? "nothing"}` : "no contract row";
      problems.push(`${site.file} pins ${site.tool} ${site.version}, ${want}`);
    }
  }
  return problems;
}

type Published = Record<string, string>;
type Waivers = Record<string, unknown>;

/**
 * Every pinned row whose version is inside the cooling period without a waiver that holds, or whose
 * age is unknown.
 */
function coolingProblems(
  entries: WaivableEntry[],
  published: Published,
  limit: number,
  now: number,
  waivers: Waivers = {},
) {
  const problems: string[] = [];
  for (const e of entries) {
    if (!e.pinned || e.pinned === "latest" || !FEEDS.has(e.source.kind)) continue;
    const age = ageDays(published[`${e.id}@${e.pinned}`], now);
    if (age === undefined) {
      problems.push(`${e.id}: no publish time recorded for ${e.pinned}; run --record-pins`);
    } else if (age < limit) {
      const key = `${e.id}@${e.pinned}`;
      const why =
        key in waivers ? waiverProblem(e, waivers[key], published[key], now) : "no waiver";
      if (why === null) continue;
      problems.push(
        `${e.id}: ${e.pinned} is ${age} days old, inside the ${limit}-day cooling period (${why})`,
      );
    }
  }
  return problems;
}

/** A waiver whose key is no pin now: `--record-pins` drops those, so one left is a hand edit. */
function staleWaivers(entries: WatchEntry[], waivers: Waivers): string[] {
  const pins = new Set(entries.map((e) => `${e.id}@${e.pinned}`));
  return Object.keys(waivers).filter((key) => !pins.has(key));
}

function repoPins(): PinSite[] {
  const read = (file: string) => readFileSync(join(ROOT, file), "utf8");
  const workflows = readdirSync(WORKFLOWS).filter((f) => /\.ya?ml$/.test(f));
  return [
    ...tomlPins(".kit.toml", read(".kit.toml")),
    ...tomlPins("mise.toml", read("mise.toml")),
    ...workflows.flatMap((f) => workflowPins(f, read(join(".github", "workflows", f)))),
    ...DATA_FILES.flatMap((f) => dataFilePins(f, read(f))),
  ];
}

const trufflehog = (pinned = "3.100.0"): WatchEntry => ({
  id: "scanner/trufflehog",
  owner: ".kit.toml",
  pinned,
  source: { kind: "github-release", repo: "trufflesecurity/trufflehog" },
});

describe("a pin inside its cooling period (fixtures)", () => {
  const published = { "scanner/trufflehog@3.100.0": "2026-11-19T22:36:12Z" };

  it("fails kit#1271's pin: trufflehog 3.100.0 at 13.4 days", () => {
    const now = Date.parse("2026-12-03T07:22:00Z");
    assert.deepEqual(coolingProblems([trufflehog()], published, 14, now), [
      "scanner/trufflehog: 3.100.0 is 13 days old, inside the 14-day cooling period (no waiver)",
    ]);
  });

  it("passes the same pin once it has cooled, and stays passed", () => {
    for (const at of ["2026-12-03T22:36:12Z", "2026-12-04T00:00:00Z", "2027-06-01T00:00:00Z"]) {
      assert.deepEqual(coolingProblems([trufflehog()], published, 14, Date.parse(at)), [], at);
    }
  });

  it("fails a bumped pin whose time was not recorded, and an unparseable time", () => {
    const now = Date.parse("2027-06-01T00:00:00Z");
    assert.deepEqual(coolingProblems([trufflehog("3.100.1")], published, 14, now), [
      "scanner/trufflehog: no publish time recorded for 3.100.1; run --record-pins",
    ]);
    const bad = { "scanner/trufflehog@3.100.0": "soon" };
    assert.equal(coolingProblems([trufflehog()], bad, 14, now).length, 1);
  });

  it("reads the pin from a vendored rule file's header, and an unreadable header as a mismatch", () => {
    const row: WatchEntry = { ...trufflehog("8.30.1"), id: "scanner/gitleaks-rules" };
    const header = (version: string) => JSON.stringify({ source: { tag: `v${version}`, version } });
    const file = join("src", "gitleaks-rules.json");
    assert.deepEqual(pinMismatches(dataFilePins(file, header("8.30.1")), [row]), []);
    assert.deepEqual(pinMismatches(dataFilePins(file, header("8.30.2")), [row]), [
      `${file} pins gitleaks-rules 8.30.2, the contract pins 8.30.1`,
    ]);
    assert.deepEqual(pinMismatches(dataFilePins(file, "{"), [row]), [
      `${file} pins gitleaks-rules (unreadable), the contract pins 8.30.1`,
    ]);
  });

  it("finds a pin site that disagrees with the contract", () => {
    const sites = [
      ...tomlPins("mise.toml", '"aqua:trufflesecurity/trufflehog" = "3.100.1"\nnode = "22"\n'),
      ...workflowPins("w.yml", "      - uses: aquasecurity/trivy-action@abc\n        with:\n"),
      ...workflowPins("w.yml", "run: pipx install semgrep==1.188.0\n"),
    ];
    const entries = [trufflehog()];
    assert.deepEqual(pinMismatches(sites, entries), [
      "mise.toml pins trufflehog 3.100.1, the contract pins 3.100.0",
      "w.yml pins trivy (unpinned), no contract row",
      "w.yml pins semgrep 1.188.0, no contract row",
    ]);
  });
});

describe("a pin inside its cooling period with a waiver (fixtures)", () => {
  const published = { "scanner/trufflehog@3.100.0": "2026-11-19T22:36:12Z" };
  const go = { ecosystem: "Go" as const, package: "github.com/trufflesecurity/trufflehog/v3" };
  const waiver = {
    fixes: ["GHSA-3r74-v83p-f4f4"],
    previous: "3.99.0",
    source: "OSV",
    checked: "2026-11-20T08:00:00Z",
  };
  const young = Date.parse("2026-12-03T07:22:00Z");

  it("passes the same young pin with an OSV waiver: a scanner's security fix need not wait", () => {
    const waivers = { "scanner/trufflehog@3.100.0": waiver };
    assert.deepEqual(
      coolingProblems([{ ...trufflehog(), osv: go }], published, 14, young, waivers),
      [],
    );
  });

  it("fails a young pin whose waiver does not hold, and says why", () => {
    const cases: [unknown, string, typeof go | undefined][] = [
      [waiver, "no OSV package is known for scanner/trufflehog", undefined],
      [{ ...waiver, source: "release notes" }, "a waiver's source must be OSV", go],
      [{ ...waiver, fixes: [] }, "a waiver names 1 to 20 advisories", go],
      [{ ...waiver, fixes: ["fixes a CVE"] }, "a waiver's fixes must be GHSA", go],
      [{ ...waiver, previous: "3.100.0" }, "a waiver's previous must be older than the pin", go],
      [{ ...waiver, checked: "2026-11-01T00:00:00Z" }, "checked after the pin was published", go],
      [{ ...waiver, checked: "2027-01-01T00:00:00Z" }, "not in the future", go],
      ["yes", "the waiver is not an object", go],
    ];
    for (const [w, why, osv] of cases) {
      const row = { ...trufflehog(), osv };
      const problems = coolingProblems([row], published, 14, young, {
        "scanner/trufflehog@3.100.0": w,
      });
      assert.equal(problems.length, 1, why);
      assert.ok(problems[0].includes(why), `${problems[0]} should say ${why}`);
    }
  });

  it("finds a waiver for a version no row pins", () => {
    const waivers = { "scanner/trufflehog@3.99.0": waiver, "scanner/trufflehog@3.100.0": waiver };
    assert.deepEqual(staleWaivers([trufflehog()], waivers), ["scanner/trufflehog@3.99.0"]);
  });
});

describe("kit's own scanner pins", () => {
  const contract = JSON.parse(
    readFileSync(join(ROOT, "contracts", "upstream-watch.json"), "utf8"),
  ) as { entries: WatchEntry[] };
  const { published, waivers } = JSON.parse(
    readFileSync(join(ROOT, "contracts", "upstream-pin-published.json"), "utf8"),
  ) as { published: Published; waivers?: Waivers };

  it("are the versions contracts/upstream-watch.json pins", () => {
    const sites = repoPins();
    for (const tool of ["trivy", "trufflehog", "semgrep", "lizard", "guarddog", "gitleaks-rules"]) {
      assert.ok(
        sites.some((s) => s.tool === tool),
        `no pin site found for ${tool}`,
      );
    }
    assert.deepEqual(pinMismatches(sites, contract.entries), []);
  });

  // Wall clock on purpose: monotonic, see the header. A bump takes its version from the
  // upstream watch report ("newest outside the 14-day cooling period"), which never fails here.
  it("have each been public for the cooling period", async () => {
    // The env is not read: KIT_MIN_RELEASE_AGE_DAYS=0 in a CI job must not switch this off.
    const limit = limitFrom(await supplyChainConfig(ROOT), {});
    assert.deepEqual(coolingProblems(contract.entries, published, limit, Date.now(), waivers), []);
  });

  it("hold no waiver for a version no row pins", () => {
    assert.deepEqual(staleWaivers(contract.entries, waivers ?? {}), []);
  });
});
