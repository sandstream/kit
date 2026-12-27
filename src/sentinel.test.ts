import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  artifactForClass,
  findingMarker,
  healthToRedFindings,
  buildProposal,
  buildProposals,
  applyDedup,
  parseSuppressions,
  runSentinel,
  proposalSummary,
  sentinelStatusLine,
  sentinelWorkflow,
  SENTINEL_CACHE,
  type RedFinding,
} from "./sentinel.js";
import type { HealthFinding } from "./health.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("artifactForClass", () => {
  it("maps class → artifact", () => {
    assert.equal(artifactForClass("code"), "draft-pr");
    assert.equal(artifactForClass("human"), "issue");
    assert.equal(artifactForClass("noise"), "suppression-pr");
  });
});

describe("healthToRedFindings", () => {
  const findings: HealthFinding[] = [
    {
      sensor: "vercel",
      source: "team/p",
      status: "red",
      title: "prod deploy failed",
      suggestedClass: "code",
    },
    {
      sensor: "resend",
      source: "resend",
      status: "red",
      title: "domain unverified",
      suggestedClass: "human",
    },
    { sensor: "sentry", source: "o/p", status: "green", title: "ok" },
    { sensor: "gitlab", source: "g/r", status: "red", title: "pipeline failed" }, // no class → human
  ];
  it("keeps only red, maps class (default human), stable id per sensor", () => {
    const red = healthToRedFindings(findings);
    assert.equal(red.length, 3);
    assert.deepEqual(
      red.map((r) => r.id),
      ["health:vercel", "health:resend", "health:gitlab"],
    );
    assert.equal(red.find((r) => r.id === "health:vercel")!.class, "code");
    assert.equal(red.find((r) => r.id === "health:gitlab")!.class, "human");
  });
});

describe("buildProposal", () => {
  it("code → draft-pr with a branch and the dedup marker in the body", () => {
    const p = buildProposal({
      id: "health:vercel",
      class: "code",
      title: "deploy failed",
      detail: "ERROR state",
    });
    assert.equal(p.artifact, "draft-pr");
    assert.equal(p.branch, "kit/sentinel/health-vercel");
    assert.ok(p.body.includes(findingMarker("health:vercel")));
    assert.deepEqual(p.labels, ["kit-sentinel", "code"]);
  });
  it("human → issue, no branch", () => {
    const p = buildProposal({ id: "health:resend", class: "human", title: "domain unverified" });
    assert.equal(p.artifact, "issue");
    assert.equal(p.branch, undefined);
  });
  it("noise → suppression-pr with a suppress title + command", () => {
    const p = buildProposal({ id: "x:y", class: "noise", title: "benign" });
    assert.equal(p.artifact, "suppression-pr");
    assert.match(p.title, /suppress x:y/);
    assert.ok(p.suggestedCommands?.some((c) => c.includes("sentinel-suppress.toml")));
    assert.match(p.suggestedCommands?.[0] ?? "", /reason/);
  });
});

describe("buildProposals + suppression", () => {
  const red: RedFinding[] = [
    { id: "health:vercel", class: "code", title: "a" },
    { id: "health:resend", class: "human", title: "b" },
  ];
  it("drops suppressed findings", () => {
    const out = buildProposals(red, new Set(["health:resend"]));
    assert.equal(out.length, 1);
    assert.equal(out[0].findingId, "health:vercel");
  });
});

describe("applyDedup", () => {
  const proposals = buildProposals([{ id: "health:vercel", class: "code", title: "a" }]);
  it("sets alreadyOpen from markers; null when not checked", () => {
    assert.equal(applyDedup(proposals, new Set(["health:vercel"]))[0].alreadyOpen, true);
    assert.equal(applyDedup(proposals, new Set(["other"]))[0].alreadyOpen, false);
    assert.equal(applyDedup(proposals, null)[0].alreadyOpen, null);
  });
});

describe("parseSuppressions", () => {
  it("reports legacy bare IDs without applying them", () => {
    const { marks, issues } = parseSuppressions('# note\nsuppress = ["health:resend", "x:y"]\n');
    assert.equal(marks.size, 0);
    assert.deepEqual(
      issues.map(({ kind, key }) => ({ kind, key })),
      [
        { kind: "legacy-id", key: "suppress[0]" },
        { kind: "legacy-id", key: "suppress[1]" },
      ],
    );
    assert.doesNotMatch(JSON.stringify(issues), /health:resend|x:y/);
  });

  it("binds positions to actual CRLF mark tables and keeps duplicate IDs invalid", () => {
    const { marks, issues } = parseSuppressions(
      [
        'decoy = """',
        "[[suppress]]",
        '"""',
        "[[suppress]]",
        'id = "fixture:accepted"',
        'reason = "Reviewed repeat reminder"',
        "[[suppress]]",
        'id = "fixture:ambiguous"',
        'reason = "Reviewed first reminder"',
        "[[suppress]]",
        'id = "fixture:ambiguous"',
        'reason = "short"',
        "[[suppress]]",
        'id = "fixture:short"',
        'reason = "short"',
      ].join("\r\n"),
    );
    assert.deepEqual(
      [...marks.values()],
      [
        {
          file: ".kit/sentinel-suppress.toml",
          key: "suppress[0]",
          line: 4,
          id: "fixture:accepted",
        },
      ],
    );
    assert.deepEqual(
      issues.map(({ kind, line }) => ({ kind, line })),
      [
        { kind: "duplicate-id", line: 7 },
        { kind: "duplicate-id", line: 10 },
        { kind: "invalid-mark", line: 13 },
      ],
    );
    assert.doesNotMatch(JSON.stringify(issues), /Reviewed first reminder|Reviewed second reminder/);
  });

  it("empty when absent", () => {
    const { marks, issues } = parseSuppressions("# no entries\n");
    assert.equal(marks.size, 0);
    assert.deepEqual(issues, []);
    const malformed = parseSuppressions('suppress = [{ id = "fixture:one", reason = ]');
    assert.equal(malformed.marks.size, 0);
    assert.equal(malformed.issues[0].kind, "malformed-file");
    assert.equal(malformed.issues[0].file, ".kit/sentinel-suppress.toml");
    assert.equal(malformed.issues[0].line, 1);
  });
});

describe("runSentinel (gather → build → dedup)", () => {
  it("wires deps and produces deduped proposals (no suppress file in /tmp)", async () => {
    const out = await runSentinel("/tmp/nonexistent-kit-repo", {
      gatherRed: async () => [{ id: "health:vercel", class: "code", title: "deploy failed" }],
      openMarkers: async () => new Set(["health:vercel"]),
    });
    assert.equal(out.proposals.length, 1);
    assert.equal(out.proposals[0].alreadyOpen, true);
  });

  it("applies only matching reviewed IDs and keeps legacy and ambiguous proposals", async (t) => {
    const cwd = mkdtempSync(join(tmpdir(), "kit-sentinel-marks-"));
    t.after(() => rmTemp(cwd));
    mkdirSync(join(cwd, ".kit"));
    writeFileSync(
      join(cwd, ".kit", "sentinel-suppress.toml"),
      [
        "suppress = [",
        '  "fixture:legacy",',
        '  { id = "fixture:accepted", reason = "Reviewed duplicate reminder" },',
        '  { id = "fixture:ambiguous", reason = "Reviewed duplicate reminder" },',
        '  { id = "fixture:ambiguous", reason = "short" },',
        '  { id = "fixture:inactive", reason = "Reviewed repeat reminder" },',
        '  { id = "private-fixture-unobserved", reason = "private-fixture-reason" , extra = true },',
        "]",
      ].join("\n"),
    );
    const ids = ["fixture:accepted", "fixture:legacy", "fixture:ambiguous", "fixture:control"];
    const report = await runSentinel(cwd, {
      gatherRed: async () => ids.map((id) => ({ id, class: "noise", title: "Fixture reminder" })),
      openMarkers: async () => new Set(["fixture:legacy"]),
    });
    assert.deepEqual(
      report.proposals.map(({ findingId }) => findingId),
      ids.slice(1),
    );
    assert.equal(report.proposals[0].alreadyOpen, true);
    assert.deepEqual(
      report.appliedSuppressions.map(({ id }) => id),
      ["fixture:accepted"],
    );
    assert.deepEqual(
      report.suppressionIssues.map(({ kind }) => kind),
      ["legacy-id", "duplicate-id", "duplicate-id", "invalid-mark"],
    );
    assert.doesNotMatch(
      JSON.stringify(report),
      /Reviewed duplicate reminder|Reviewed repeat reminder|private-fixture|fixture:inactive/,
    );
  });
});

it("keeps all proposals for invalid UTF-8 and a linked suppression directory", async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "kit-sentinel-unreadable-"));
  t.after(() => rmTemp(cwd));
  const inside = join(cwd, ".kit");
  const linkedProject = join(cwd, "project");
  mkdirSync(inside);
  mkdirSync(linkedProject);
  const path = join(inside, "sentinel-suppress.toml");
  writeFileSync(path, Buffer.concat([Buffer.from("# private-fixture\n"), Buffer.from([0xff])]));
  const deps = {
    gatherRed: async (): Promise<RedFinding[]> => [
      { id: "fixture:one", class: "noise", title: "Synthetic reminder" },
    ],
    openMarkers: async () => new Set<string>(),
  };
  const malformed = await runSentinel(cwd, deps);
  assert.equal(malformed.proposals.length, 1);
  assert.equal(malformed.suppressionIssues[0]?.kind, "malformed-file");
  assert.doesNotMatch(JSON.stringify(malformed.suppressionIssues), /private-fixture/);
  writeFileSync(path, 'suppress = ["fixture:one"]');
  symlinkSync(
    inside,
    join(linkedProject, ".kit"),
    process.platform === "win32" ? "junction" : "dir",
  );
  const linked = await runSentinel(linkedProject, deps);
  assert.equal(linked.proposals.length, 1);
  assert.deepEqual(linked.appliedSuppressions, []);
  assert.equal(linked.suppressionIssues[0]?.kind, "unreadable-file");
});

describe("proposalSummary (#53 L3)", () => {
  const red: RedFinding[] = [
    { id: "health:vercel", class: "code", title: "deploy failed" },
    { id: "health:resend", class: "human", title: "domain unverified" },
    { id: "x:y", class: "noise", title: "benign" },
  ];
  it("counts total, fresh (not already open), and per-class", () => {
    // only the code finding already has an open artifact
    const proposals = applyDedup(buildProposals(red), new Set(["health:vercel"]));
    const s = proposalSummary(proposals);
    assert.equal(s.total, 3);
    assert.equal(s.fresh, 2); // resend + x:y fresh; vercel already open
    assert.deepEqual(s.byClass, { code: 1, human: 1, noise: 1 });
  });
  it("treats unchecked dedup (null) as fresh", () => {
    const s = proposalSummary(applyDedup(buildProposals(red), null));
    assert.equal(s.fresh, 3);
  });
});

describe("sentinelStatusLine (#53 surface)", () => {
  it("carries when the run finished, and says so once it is over a week old", () => {
    const red = healthToRedFindings([]);
    const at = new Date("2026-12-01T06:00:00Z");
    assert.equal(proposalSummary(buildProposals(red), at).at, "2026-12-01T06:00:00.000Z");
    const s = {
      total: 1,
      fresh: 1,
      byClass: { code: 1, human: 0, noise: 0 },
      at: at.toISOString(),
    };
    const line = (day: string) => sentinelStatusLine(s, new Date(`${day}T06:00:00Z`));
    assert.equal(line("2026-12-08"), "[sentinel · 1 fresh]");
    assert.equal(line("2026-12-26"), "[sentinel · 1 fresh, last run 25 days ago]");
  });
  it("is null when nothing fresh (or no cache)", () => {
    assert.equal(sentinelStatusLine(null), null);
    assert.equal(
      sentinelStatusLine({ total: 2, fresh: 0, byClass: { code: 0, human: 0, noise: 0 } }),
      null,
    );
  });
  it("renders fresh count, and flags human items needing the user", () => {
    assert.equal(
      sentinelStatusLine({ total: 3, fresh: 3, byClass: { code: 2, human: 1, noise: 0 } }),
      "[sentinel · 3 fresh, 1 need you]",
    );
    assert.equal(
      sentinelStatusLine({ total: 1, fresh: 1, byClass: { code: 1, human: 0, noise: 0 } }),
      "[sentinel · 1 fresh]",
    );
  });
});

describe("sentinelWorkflow (#53 scheduler)", () => {
  it("emits a runnable GHA workflow with the default weekly cron", () => {
    const wf = sentinelWorkflow();
    assert.match(wf, /cron: "0 7 \* \* 1"/);
    assert.match(wf, /kit sentinel run --json/);
    assert.match(wf, /name: kit-sentinel/);
    // GHA expression survived the template literal (not interpolated to empty)
    assert.ok(wf.includes("${{ github.token }}"));
  });
  it("honours a custom schedule", () => {
    assert.match(sentinelWorkflow("0 0 * * *"), /cron: "0 0 \* \* \*"/);
  });
});

describe("SENTINEL_CACHE", () => {
  it("points under the .kit dir", () => {
    assert.equal(SENTINEL_CACHE, ".kit/sentinel.json");
  });
});
