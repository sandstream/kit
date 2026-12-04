import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { AirGapView, RegistryDoc } from "./triage-cooling.js";
import type { ReviewDeps } from "./triage-review-evidence.js";
import {
  classify,
  FALSE_PASS_RATE_MIN_ROWS,
  renderReview,
  reviewLedger,
  type ReviewReport,
} from "./triage-review.js";

const OPEN: AirGapView = { enabled: false, mirrors: {} };
const PASS_AT = "2026-11-01T12:00:00.000Z";
const NPM = "https://registry.npmjs.org";

type Osv = Record<string, { id: string; published?: string }[] | null>;

/** Canned registry and OSV answers. No network: an unlisted URL is a failed fetch. */
function deps(docs: Record<string, RegistryDoc | null>, osv: Osv, calls: string[] = []) {
  const d: ReviewDeps = {
    env: {},
    now: () => Date.parse("2026-12-03T00:00:00Z"),
    getJson: async () => null,
    airGap: async () => OPEN,
    getDoc: async (url) => {
      calls.push(url);
      return docs[url] ?? null;
    },
    postJson: async (url, body) => {
      calls.push(url);
      const b = body as { package: { name: string }; version: string };
      const answer = osv[`${b.package.name}@${b.version}`];
      return answer === null ? null : { vulns: answer ?? [] };
    },
  };
  return d;
}

const npmDoc = (version: string, extra: Record<string, unknown> = {}): RegistryDoc => ({
  status: 200,
  body: { versions: { [version]: extra }, time: { [version]: "2026-10-01T00:00:00Z" } },
});

const row = (target: string, more: Record<string, unknown> = {}, type = "npm") =>
  JSON.stringify({ timestamp: PASS_AT, type, target, sandbox: false, granter: "x", ...more });

async function review(lines: string[], d: ReviewDeps, air = OPEN): Promise<ReviewReport> {
  return reviewLedger(`${lines.join("\n")}\n`, d, air);
}

describe("kit triage review classifies each PASS against today's evidence", () => {
  it("false-pass: a MAL- record published after the PASS", async () => {
    const d = deps(
      { [`${NPM}/evil`]: npmDoc("1.0.0") },
      { "evil@1.0.0": [{ id: "MAL-2026-1", published: "2026-11-10T00:00:00Z" }] },
    );
    const r = await review([row("evil@1.0.0")], d);
    assert.equal(r.rows[0].class, "false-pass");
    assert.equal(r.rows[0].evidence[0].date, "2026-11-10T00:00:00Z");
    const text = renderReview(r, ".kit-triage.jsonl").join("\n");
    assert.match(text, /FALSE-PASS {2}line 1 {2}npm evil@1\.0\.0/);
    assert.match(text, /passed 2026-11-01T12:00:00\.000Z/);
    assert.match(text, /MAL-2026-1 \(OSV\) {2}dated 2026-11-10/);
  });

  it("missed-known: evidence dated before the PASS, with the kit version, or unknown for an old row", async () => {
    const d = deps(
      { [`${NPM}/old`]: npmDoc("2.0.0") },
      { "old@2.0.0": [{ id: "MAL-2026-2", published: "2026-10-01T00:00:00Z" }] },
    );
    const r = await review([row("old@2.0.0", { kitVersion: "7.7.0" }), row("old@2.0.0")], d);
    assert.deepEqual(
      r.rows.map((x) => [x.class, x.knew]),
      [
        ["missed-known", "kit 7.7.0"],
        ["missed-known", "kit version unknown (receipt predates the field)"],
      ],
    );
    const text = renderReview(r, ".kit-triage.jsonl").join("\n");
    assert.match(text, /receipt written by: kit 7\.7\.0/);
    assert.match(text, /receipt written by: kit version unknown \(receipt predates the field\)/);
  });

  it("clean: every probe ran and found nothing; the version comes from the receipt", async () => {
    const d = deps({ [`${NPM}/ok`]: npmDoc("3.1.0") }, { "ok@3.1.0": [] });
    const r = await review([row("ok", { version: "3.1.0" })], d);
    assert.equal(r.rows[0].class, "clean");
    assert.equal(r.counts.clean, 1);
  });

  it("unverifiable, never clean: a failed fetch, and a bare name with no version", async () => {
    const d = deps({}, { "gone@1.0.0": null });
    const r = await review([row("gone@1.0.0"), row("bare")], d);
    assert.deepEqual(
      r.rows.map((x) => x.class),
      ["unverifiable", "unverifiable"],
    );
    assert.match(r.rows[0].reason!, /registry could not be read; OSV could not be queried/);
    assert.match(r.rows[1].reason!, /names no exact version/);
    assert.equal(r.counts.clean, 0);
  });

  it("air-gapped: nothing is queried and the row says why", async () => {
    const calls: string[] = [];
    const air: AirGapView = { enabled: true, mirrors: {} };
    const d = deps({}, {}, calls);
    const r = await review([row("x@1.0.0"), row("y==2.0", {}, "pip")], d, air);
    assert.deepEqual(calls, []);
    assert.ok(r.rows.every((x) => x.class === "unverifiable" && /air-gap/.test(x.reason!)));
  });
});

describe("kit triage review: withdrawals and ledger lines", () => {
  it("an undated withdrawal is withdrawn-date-unknown, not false-pass", async () => {
    const tag = "https://api.github.com/repos/o/r/releases/tags/v1.0.0";
    const d = deps(
      {
        [`${NPM}/dep`]: npmDoc("1.0.0", { deprecated: "use other" }),
        "https://pypi.org/pypi/py/json": {
          status: 200,
          body: { releases: { "2.0": [{ yanked: true, yanked_reason: "bad build" }] } },
        },
        [tag]: { status: 404, body: null },
      },
      { "dep@1.0.0": [], "py@2.0": [] },
    );
    const asset = "https://github.com/o/r/releases/download/v1.0.0/tool.tgz";
    const r = await review(
      [row("dep@1.0.0"), row("py==2.0", {}, "pip"), row(asset, {}, "release")],
      d,
    );
    assert.deepEqual(
      r.rows.map((x) => [x.class, x.evidence[0]?.detail]),
      [
        ["withdrawn-date-unknown", "deprecated: use other"],
        ["withdrawn-date-unknown", "yanked: bad build"],
        ["withdrawn-date-unknown", "release no longer served (deleted)"],
      ],
    );
    const text = renderReview(r, "l").join("\n");
    assert.match(text, /date not published by the source/);
    assert.match(text, /WITHDRAWN-DATE-UNKNOWN {2}line 1 {2}npm dep@1\.0\.0/);
    assert.equal(r.counts["false-pass"], 0);
  });

  it("an undated npm deprecation already in a document modified before the PASS is missed-known", async () => {
    const doc = npmDoc("1.0.0", { deprecated: "old" });
    (doc.body as { time: Record<string, string> }).time.modified = "2026-10-15T00:00:00Z";
    const r = await review([row("dep@1.0.0")], deps({ [`${NPM}/dep`]: doc }, { "dep@1.0.0": [] }));
    assert.equal(r.rows[0].class, "missed-known");
    assert.match(renderReview(r, "l").join("\n"), /no later than 2026-10-15T00:00:00Z/);
  });

  it("a torn line and an unsupported type are reported as unverifiable rows, not dropped", async () => {
    const r = await review(
      ['{"timestamp":"2026-11-0', row("./skills/x", {}, "skill")],
      deps({}, {}),
    );
    assert.equal(r.rows.length, 2);
    assert.match(r.rows[0].reason!, /line 1 is damaged/);
    assert.match(r.rows[1].reason!, /skill has no registry identity/);
  });

  it("--since keeps rows at or after the date", async () => {
    const old = JSON.stringify({ timestamp: "2026-01-01T00:00:00Z", type: "skill", target: "a" });
    const r = await reviewLedger(
      `${old}\n${row("./b", {}, "skill")}\n`,
      deps({}, {}),
      OPEN,
      Date.parse("2026-06-01"),
    );
    assert.deepEqual(
      r.rows.map((x) => x.target),
      ["./b"],
    );
  });
});

describe("the false-pass rate floor", () => {
  it("prints counts and no rate below the floor, a rate at it", async () => {
    const d = deps({ [`${NPM}/ok`]: npmDoc("1.0.0") }, { "ok@1.0.0": [] });
    const few = await review([row("ok@1.0.0")], d);
    assert.equal(few.rate, null);
    assert.match(renderReview(few, "l").join("\n"), /too small a sample \(the floor is 30\)/);
    const many = await review(Array(FALSE_PASS_RATE_MIN_ROWS).fill(row("ok@1.0.0")), d);
    assert.equal(many.rate, 0);
    assert.match(renderReview(many, "l").join("\n"), /false-pass rate: 0\.0% \(0 of 30/);
  });

  it("leaves withdrawn-date-unknown rows out of the rate and out of the floor", async () => {
    const d = deps(
      { [`${NPM}/ok`]: npmDoc("1.0.0"), [`${NPM}/dep`]: npmDoc("1.0.0", { deprecated: "x" }) },
      { "ok@1.0.0": [], "dep@1.0.0": [] },
    );
    const rows = [...Array(29).fill(row("ok@1.0.0")), row("dep@1.0.0")];
    const short = await review(rows, d);
    assert.deepEqual([short.counts["withdrawn-date-unknown"], short.verifiable], [1, 29]);
    assert.equal(short.rate, null, "29 verifiable rows is below the floor");
    const text = renderReview(short, "l").join("\n");
    assert.match(text, /29 verifiable row\(s\)/);
    assert.match(text, /1 withdrawn-date-unknown row\(s\) not counted/);
    const enough = await review([...rows, row("ok@1.0.0")], d);
    assert.deepEqual([enough.verifiable, enough.rate], [30, 0]);
  });

  it("classify fails closed: gaps with no evidence are unverifiable, evidence outweighs gaps", () => {
    const at = { passAt: Date.parse(PASS_AT) };
    assert.equal(classify(at, [], ["x"]).class, "unverifiable");
    const later = { kind: "malicious" as const, detail: "MAL", date: "2026-12-01T00:00:00Z" };
    assert.equal(classify(at, [later], ["x"]).class, "false-pass");
    const undated = { kind: "withdrawn" as const, detail: "yanked", date: null };
    assert.equal(classify(at, [undated], []).class, "withdrawn-date-unknown");
    assert.equal(classify(at, [undated, later], []).class, "false-pass", "a dated record decides");
  });
});
