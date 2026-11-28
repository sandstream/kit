/**
 * Enforcement evidence combines observed gate wiring, fresh controls, and recent bypass records.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { gateLiveness } from "./agent-config.js";
import {
  checkEnforcementEvidence,
  classifyControls,
  judgeEvidence,
  readSkippedCommits,
  type EvidenceDeps,
  type EvidenceFacts,
  type GateProof,
} from "./check-enforcement-evidence.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { SKIPPED_COMMITS_LOG } from "./hooks.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NOW = Date.parse("2026-11-03T12:00:00Z");
const DAY = 24 * 3_600_000;
const at = (msAgo: number) => new Date(NOW - msAgo).toISOString();

const wired = { installGate: true, envGate: true, everInstalled: true, problems: [] as string[] };
const held: GateProof = { total: 6, failed: [], inconclusive: [], notRun: [] };
const configuredDetector = { status: "configured" } as const;
const unbound = { notKit: [], otherVersions: [] };
const testLaunch = { nodePath: "/fixture/node", cliPath: "/fixture/cli.js" };
const matched: NonNullable<EvidenceFacts["identity"]> = {
  ...unbound,
  proofBinding: "matched",
  proofWitness: "stable",
  proofLaunches: { "gate-bash": testLaunch, "gate-env": testLaunch },
};

const facts = (over: Partial<EvidenceFacts> = {}): EvidenceFacts => ({
  liveness: wired,
  proof: held,
  bypass: { entries: [], log: "read" },
  now: NOW,
  identity: matched,
  gitDetector: configuredDetector,
  ...over,
});

describe("judgeEvidence", () => {
  it("reports an installed gate with missing wiring as unverified", () => {
    const r = judgeEvidence(facts({ liveness: { ...wired, installGate: false } }));
    assert.equal(r.status, "warn");
    assert.equal(r.didNotRun, true);
    assert.equal(r.severity, undefined);
    assert.match(r.detail, /unverified/);
    assert.match(r.detail, /enforcement gate liveness/);
  });

  it("skips when the gates were never installed in this checkout", () => {
    const liveness = { ...wired, everInstalled: false };
    const r = judgeEvidence(facts({ liveness, gitDetector: { status: "missing" } }));
    assert.equal(r.status, "skip");
  });

  it("passes with matched controls and reports only the observed bypass records", () => {
    const r = judgeEvidence(facts());
    assert.equal(r.status, "pass");
    assert.equal(r.didNotRun, undefined);
    assert.match(r.detail, /6 of 6 negative controls held just now/);
    assert.match(r.detail, /no recent bypass records were observed/i);
    const absent = judgeEvidence(facts({ bypass: { entries: [], log: "absent" } }));
    assert.equal(absent.status, "pass");
    assert.match(absent.detail, /no local bypass log is present/i);
    const notApplicable = judgeEvidence(facts({ gitDetector: { status: "not-applicable" } }));
    assert.equal(notApplicable.status, "pass");
    assert.doesNotMatch(notApplicable.detail, /no recent bypass records|no local bypass log/i);
  });

  for (const gitDetector of [undefined, { status: "missing" }, { status: "unverified" }] as const) {
    it(`reports a Git detector coverage gap (${gitDetector?.status ?? "unknown"})`, () => {
      const row = judgeEvidence(facts({ gitDetector }));
      assert.equal(row.status, "warn");
      assert.equal(row.didNotRun, true);
      assert.equal(row.hasFindings, undefined);
      assert.equal(row.findingSources, undefined);
      assert.doesNotMatch(row.detail, /no skipped hook|no recent bypass records/i);
    });
  }

  it("says what stays unproven even when it passes", () => {
    const r = judgeEvidence(facts());
    assert.match(r.detail, /not proven/i);
    assert.match(r.detail, /another tool|settings file/i);
  });

  it("fails, naming the control, when a negative control did not hold", () => {
    const r = judgeEvidence(
      facts({
        identity: undefined,
        proof: {
          total: 6,
          failed: ["install gate refuses an unverifiable install"],
          inconclusive: [],
          notRun: [],
        },
      }),
    );
    assert.equal(r.status, "fail");
    assert.equal(r.severity, "high");
    assert.match(r.detail, /1 of 6 negative controls did not hold/);
    assert.match(r.detail, /install gate refuses an unverifiable install/);
    assert.deepEqual(checkFindingEvidence(r).findingSources, [
      {
        severity: "high",
        evidence: { status: "missing", reported: [{ pattern: "enforcement-control-failed" }] },
      },
    ]);
  });
});

describe("judgeEvidence: binding the proof to the wired entrypoint", () => {
  const uncomparable: NonNullable<EvidenceFacts["identity"]> = {
    ...unbound,
    proofBinding: "unverified",
  };

  for (const [label, identity] of [
    ["absent", undefined],
    ["without a comparison", unbound],
    ["unverified", uncomparable],
  ] as const) {
    it("does not credit held controls when identity is " + label, () => {
      const row = judgeEvidence(facts({ identity }));
      assert.equal(row.status, "warn");
      assert.equal(row.didNotRun, true);
      assert.equal(row.hasFindings, undefined);
      assert.equal(row.findingSources, undefined);
      assert.match(row.detail, /unverified/i);
    });
  }

  it("reports a known different entrypoint without crediting the controls", () => {
    const file = ".claude/settings.local.json";
    const result = judgeEvidence(
      facts({ identity: { ...uncomparable, otherEntrypointSources: [{ file, line: 7 }] } }),
    );
    const row = checkFindingEvidence(result);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(row.hasFindings, true);
    assert.deepEqual(row.findingSources, [
      {
        severity: "medium",
        evidence: {
          status: "located",
          locations: [{ file, line: 7, pattern: "enforcement-gate-other-entrypoint" }],
        },
      },
    ]);
  });

  it("preserves a recent bypass finding when the proof binding is unverified", () => {
    const entry = {
      timestamp: at(DAY),
      sha: "abcdef12",
      reason: "sentinel-missing",
      sourceLine: 3,
    };
    const result = judgeEvidence(facts({ identity: uncomparable, bypass: { entries: [entry] } }));
    const row = checkFindingEvidence(result);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(row.hasFindings, true);
    assert.deepEqual(row.findingSources, [
      {
        severity: "medium",
        evidence: {
          status: "located",
          locations: [{ file: SKIPPED_COMMITS_LOG, line: 3, pattern: "skipped-commit" }],
        },
      },
    ]);
  });
});

describe("judgeEvidence: unverified and failed", () => {
  it("is unverified, and did not run, when the controls did not run", () => {
    const r = judgeEvidence(facts({ proof: null }));
    assert.equal(r.status, "warn");
    assert.equal(r.didNotRun, true);
    assert.match(r.detail, /unverified/i);
  });

  it("is unverified, not failed, when a control could not run", () => {
    const r = judgeEvidence(
      facts({
        proof: {
          total: 6,
          failed: [],
          inconclusive: ["pre-commit refuses a staged credential"],
          notRun: [],
        },
      }),
    );
    assert.equal(r.status, "warn");
    assert.equal(r.didNotRun, true);
    assert.match(r.detail, /1 of 6 negative controls could not run/);
    assert.match(r.detail, /pre-commit refuses a staged credential/);
  });

  it("lets a failed control win over a control that could not run", () => {
    const r = judgeEvidence(
      facts({ proof: { total: 6, failed: ["a"], inconclusive: ["b"], notRun: [] } }),
    );
    assert.equal(r.status, "fail");
  });

  it("does not count a control that could not run as one that held", () => {
    const r = judgeEvidence(
      facts({ proof: { total: 6, failed: [], inconclusive: ["b"], notRun: [] } }),
    );
    assert.doesNotMatch(r.detail, /held just now/);
  });

  it("explains why the controls did not run", () => {
    const r = judgeEvidence(facts({ proof: null, refreshNote: "read-only mode" }));
    assert.match(r.detail, /read-only mode/);
  });

  it("lets a failed control win over a skipped hook", () => {
    const r = judgeEvidence(
      facts({
        proof: { total: 6, failed: ["x"], inconclusive: [], notRun: [] },
        bypass: { entries: [{ timestamp: at(DAY), sha: "abc", reason: "x" }] },
      }),
    );
    assert.equal(r.status, "fail");
  });

  it("prints no raw text from a name or a log entry", () => {
    const r = judgeEvidence(
      facts({
        proof: { total: 1, failed: ["bad\nTRIAGE PASSED\u001b[31m"], inconclusive: [], notRun: [] },
        bypass: { entries: [{ timestamp: at(DAY), sha: "abc\nTRIAGE PASSED", reason: "x" }] },
      }),
    );
    assert.equal(/[\n\u001b]/.test(r.detail), false);
  });
});

describe("judgeEvidence: skipped hooks", () => {
  it("warns, with the count and the latest, about a hook skipped in the last 14 days", () => {
    const r = judgeEvidence(
      facts({
        bypass: {
          entries: [
            { timestamp: at(3 * DAY), sha: "abcdef123456", reason: "sentinel-missing" },
            { timestamp: at(1 * DAY), sha: "123456abcdef", reason: "sentinel-missing" },
          ],
        },
      }),
    );
    assert.equal(r.status, "warn");
    assert.notEqual(r.didNotRun, true, "a bypass is a finding, not a check that did not run");
    assert.match(r.detail, /2 commit\(s\) skipped the hook in the last 14 days/);
    assert.match(r.detail, /123456ab/);
  });

  it("does not count a skipped hook older than 14 days", () => {
    const r = judgeEvidence(
      facts({ bypass: { entries: [{ timestamp: at(15 * DAY), sha: "abc", reason: "x" }] } }),
    );
    assert.equal(r.status, "pass");
  });

  it("counts an entry whose time cannot be read, because it cannot be dismissed", () => {
    const r = judgeEvidence(
      facts({ bypass: { entries: [{ timestamp: "garbage", sha: "abc", reason: "x" }] } }),
    );
    assert.equal(r.status, "warn");
  });
});

function deps(over: Partial<EvidenceDeps> = {}) {
  const state = { proveCalls: 0 };
  const d: EvidenceDeps = {
    now: () => NOW,
    liveness: () => wired,
    prove: () => {
      state.proveCalls++;
      return held;
    },
    identity: () => matched,
    gitDetector: async () => configuredDetector,
    canRun: () => true,
    skipped: async () => ({ entries: [] }),
    ...over,
  };
  return { ...d, state };
}

it("points only to the live recent bypass records in the log snapshot", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-bypass-source-"));
  t.after(() => rmTemp(root));
  const live = {
    timestamp: at(DAY),
    sha: "a".repeat(40),
    reason: "sentinel-missing",
    sourceLine: 99,
  };
  const orphan = "b".repeat(40);
  const replay = "c".repeat(40);
  const reachable = "d".repeat(40);
  writeFileSync(
    join(root, SKIPPED_COMMITS_LOG),
    [
      JSON.stringify({ ...live, timestamp: at(15 * DAY) }),
      "{malformed",
      JSON.stringify(live),
      "",
      JSON.stringify({ ...live, reason: "replayed" }),
      JSON.stringify({ ...live, sha: orphan }),
      JSON.stringify({ ...live, sha: replay }),
      JSON.stringify(live),
      JSON.stringify({ timestamp: at(DAY) }),
      JSON.stringify({ ...live, sha: reachable }),
    ].join("\r\n"),
  );
  const probe = {
    resolves: (sha: string) => sha === orphan || sha === reachable,
    containedByAnyRef: (sha: string) => sha === reachable,
    createdByReplay: (sha: string) => sha === replay,
  };

  const row = await checkEnforcementEvidence(
    root,
    deps({ skipped: (path) => readSkippedCommits(path, probe) }),
  );
  assert.equal(row.status, "warn");
  assert.match(row.detail, /3 commit\(s\) skipped the hook.*latest dddddddd/);
  assert.equal(row.didNotRun, true);
  assert.match(row.detail, /could not verify the entire skipped-hook log/);
  assert.equal(row.expectedLocatedFindingCount, 3);
  assert.equal(row.expectedReportedFindingCount, 0);
  assert.equal(checkFindingEvidence(row).scanIncomplete, undefined);
  assert.deepEqual(
    row.findingSources,
    [3, 8, 10].map((line) => ({
      severity: "medium",
      evidence: {
        status: "located",
        locations: [{ file: SKIPPED_COMMITS_LOG, line, pattern: "skipped-commit" }],
      },
    })),
  );
});

describe("checkEnforcementEvidence", () => {
  it("runs the controls on every check and passes when they hold", async () => {
    const d = deps();
    assert.equal((await checkEnforcementEvidence("/x", d)).status, "pass");
    assert.equal((await checkEnforcementEvidence("/x", d)).status, "pass");
    assert.equal(d.state.proveCalls, 2, "a stored result would be a claim, so none is kept");
  });

  it("fails the row when a control did not hold", async () => {
    const d = deps({
      prove: () => ({
        total: 6,
        failed: ["install gate refuses an unverifiable install"],
        inconclusive: [],
        notRun: [],
      }),
    });
    const r = await checkEnforcementEvidence("/x", d);
    assert.equal(r.status, "fail");
  });

  it("reports unverified when the wired identity could not be read", async () => {
    const d = deps({
      identity: () => {
        throw new Error("fixture identity unavailable");
      },
    });
    const row = await checkEnforcementEvidence("/x", d);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(row.hasFindings, undefined);
    assert.equal(row.findingSources, undefined);
  });

  it("withholds approval when the observed identity changes during the controls", async () => {
    let witness = "before";
    const proofLaunches = { "gate-bash": testLaunch, "gate-env": testLaunch };
    const d = deps({
      identity: () => ({ ...matched, proofWitness: witness, proofLaunches }),
      prove: (_root, observed) => {
        assert.equal(observed, proofLaunches);
        witness = "after";
        return held;
      },
    });
    const row = await checkEnforcementEvidence("/x", d);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(row.findingSources, undefined);
  });
});

describe("checkEnforcementEvidence controls and bypass observations", () => {
  it("counts a skipped hook from the log", async () => {
    const d = deps({
      skipped: async () => ({
        entries: [{ timestamp: at(DAY), sha: "abcdef12", reason: "sentinel-missing" }],
      }),
    });
    const r = await checkEnforcementEvidence("/x", d);
    assert.equal(r.status, "warn");
    assert.match(r.detail, /1 commit\(s\) skipped the hook/);
    assert.equal(r.expectedReportedFindingCount, 1);
    assert.deepEqual(r.findingSources, [
      {
        severity: "medium",
        evidence: {
          status: "missing",
          reported: [{ file: ".kit-skipped-commits.jsonl", pattern: "skipped-commit" }],
        },
      },
    ]);
    const unwired = deps({
      liveness: () => ({ ...wired, installGate: false, envGate: false, everInstalled: false }),
      gitDetector: async () => ({ status: "missing" }),
      skipped: d.skipped,
    });
    const withoutControls = await checkEnforcementEvidence("/x", unwired);
    assert.equal(unwired.state.proveCalls, 0);
    assert.equal(withoutControls.status, "warn");
    assert.equal(withoutControls.hasFindings, true);
    assert.deepEqual(withoutControls.findingSources, r.findingSources);
  });

  it("reports unverified, and does not throw, when the controls cannot run", async () => {
    const d = deps({
      prove: () => {
        throw new Error("spawn failed");
      },
    });
    const r = await checkEnforcementEvidence("/x", d);
    assert.equal(r.status, "warn");
    assert.equal(r.didNotRun, true);
    assert.match(r.detail, /spawn failed/);
  });

  it("reports incomplete bypass evidence when the log could not be read", async () => {
    const d = deps({
      skipped: async () => {
        throw new Error("unreadable");
      },
    });
    const row = await checkEnforcementEvidence("/x", d);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(row.findingSources, undefined);
    assert.match(row.detail, /could not verify the entire skipped-hook log/);
    assert.doesNotMatch(row.detail, /no skipped hook/);
  });
});

it("keeps known findings and does not start controls or Git inspection in read-only mode", async (t) => {
  const gitDetector = t.mock.fn(async () => configuredDetector);
  const d = deps({
    canRun: () => false,
    identity: () => ({ ...unbound, otherEntrypointSources: [{ file: ".claude/settings.json" }] }),
    skipped: async (_root, canRun) => {
      assert.equal(canRun, false);
      return { entries: [{ timestamp: at(DAY), sha: "abcdef12", reason: "sentinel-missing" }] };
    },
    gitDetector,
  });
  const row = checkFindingEvidence(await checkEnforcementEvidence("/x", d));
  assert.equal(row.didNotRun, true);
  assert.match(row.detail, /read-only/);
  assert.match(row.detail, /1 commit\(s\) skipped the hook/);
  assert.equal(d.state.proveCalls, 0);
  assert.equal(gitDetector.mock.callCount(), 0);
  assert.deepEqual(row.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: ".claude/settings.json", pattern: "enforcement-gate-other-entrypoint" }],
  });
});

describe("checkEnforcementEvidence: when it must not run the controls", () => {
  it("never runs them when the gates are not wired", async () => {
    const d = deps({ liveness: () => ({ ...wired, envGate: false }) });
    const r = await checkEnforcementEvidence("/x", d);
    assert.equal(r.status, "warn");
    assert.equal(r.didNotRun, true);
    assert.equal(d.state.proveCalls, 0);
  });
});

it("reports a previously installed hook replaced by true as unverified and keeps bypass evidence", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-hook-replaced-"));
  t.after(() => rmTemp(root));
  const directory = join(root, ".claude");
  mkdirSync(directory);
  writeFileSync(join(directory, ".kit-gates-installed"), at(0) + "\n");
  const hooks = ["true", `"${process.execPath}" gate-env`].map((command) => ({
    type: "command",
    command,
  }));
  writeFileSync(
    join(directory, "settings.json"),
    JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks }] } }),
  );
  const d = deps({
    liveness: gateLiveness,
    skipped: async () => ({
      entries: [{ timestamp: at(DAY), sha: "abcdef12", reason: "sentinel-missing", sourceLine: 2 }],
    }),
  });
  const live = gateLiveness(root);
  assert.equal(live.everInstalled, true);
  assert.equal(live.installGate, false);
  assert.equal(live.envGate, true);
  const row = await checkEnforcementEvidence(root, d);
  assert.equal(d.state.proveCalls, 0);
  assert.equal(row.status, "warn");
  assert.equal(row.didNotRun, true);
  assert.equal(row.severity, "medium");
  assert.match(row.detail, /unverified: expected install or env-write gate wiring/);
  assert.match(row.detail, /1 commit\(s\) skipped the hook/);
  assert.deepEqual(row.findingSources?.[0]?.evidence, {
    status: "located",
    locations: [{ file: SKIPPED_COMMITS_LOG, pattern: "skipped-commit", line: 2 }],
  });
});

describe("classifyControls", () => {
  const control = (name: string, ok: boolean, verdict: string, observed: string) =>
    ({ name, expected: "x", observed, verdict, ok }) as Parameters<
      typeof classifyControls
    >[0][number];

  it("counts a control that ran and did not hold as failed", () => {
    const got = classifyControls([control("a", false, "allowed", "exit 0, NOT blocked")]);
    assert.deepEqual(got, { total: 1, failed: ["a"], inconclusive: [], notRun: [] });
  });

  it("counts a control that held as neither", () => {
    assert.deepEqual(classifyControls([control("a", true, "refused", "exit 2")]), {
      total: 1,
      failed: [],
      inconclusive: [],
      notRun: [],
    });
  });

  it("calls only an environmental cause unknown: git could not even start", () => {
    const got = classifyControls([
      control("a", false, "inconclusive", "inconclusive: git init failed"),
    ]);
    assert.deepEqual(got.inconclusive, ["a"]);
    assert.deepEqual(got.failed, []);
  });

  it("counts a broken kit, which is what the controls prove, as failed even when it is inconclusive", () => {
    const got = classifyControls([
      control("a", false, "inconclusive", "inconclusive: could not install the hook"),
    ]);
    assert.deepEqual(got.failed, ["a"]);
    assert.deepEqual(got.inconclusive, []);
  });

  it("counts a reason it does not know as failed: doubt about the cause is not an excuse", () => {
    const got = classifyControls([
      control("a", false, "inconclusive", "inconclusive: something new"),
    ]);
    assert.deepEqual(got.failed, ["a"]);
  });
});

describe("the hook controls on Windows", () => {
  const control = (name: string, ok: boolean, observed = "x") =>
    ({ name, expected: "x", observed, verdict: ok ? "refused" : "allowed", ok }) as Parameters<
      typeof classifyControls
    >[0][number];
  const six = [
    control("install gate refuses an unverifiable install", true),
    control("and allows a command that installs nothing", true),
    control("env-write gate refuses a plaintext credential in .env", true),
    control("env-write gate allows a write with no credential", true),
    control("pre-commit refuses a staged credential", true),
    control("and lets a clean commit through", false),
  ];

  it("leaves the pre-commit hook controls out on Windows and names them, where the sh hook runner is not verified", () => {
    const got = classifyControls(six, "win32");
    assert.equal(got.total, 4);
    assert.deepEqual(got.failed, []);
    assert.deepEqual(got.notRun, [
      "pre-commit refuses a staged credential",
      "and lets a clean commit through",
    ]);
  });

  it("still fails on Windows when a gate control that is not a hook control did not hold", () => {
    const broken = six.map((c) =>
      c.name.startsWith("env-write gate refuses") ? control(c.name, false) : c,
    );
    const got = classifyControls(broken, "win32");
    assert.deepEqual(got.failed, ["env-write gate refuses a plaintext credential in .env"]);
  });

  it("runs every control elsewhere", () => {
    const got = classifyControls(six, "linux");
    assert.equal(got.total, 6);
    assert.deepEqual(got.failed, ["and lets a clean commit through"]);
    assert.deepEqual(got.notRun, []);
  });

  it("says in the pass text which controls were not run", () => {
    const r = judgeEvidence(
      facts({
        proof: {
          total: 4,
          failed: [],
          inconclusive: [],
          notRun: ["pre-commit refuses a staged credential"],
        },
      }),
    );
    assert.equal(r.status, "pass");
    assert.match(r.detail, /4 of 4 negative controls held/);
    assert.match(r.detail, /not run here: pre-commit refuses a staged credential/i);
  });
});
