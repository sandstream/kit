/**
 * The verdict rules, separated from the mechanics so they can be tested without a package manager.
 *
 * Four states, and three of them are the interesting ones:
 *
 *   - **no baseline** → skip with the command to adopt one. Opt-in by construction: without a
 *     committed baseline there is no "new" to compare against, and warning about a choice nobody
 *     has made yet is noise.
 *   - **new advisory** → fail at the worst severity among the new ones, with remaining debt named
 *     so the size is visible without opening the file.
 *   - **stale entry** → fail as well. This is the rule that keeps the file honest: without it the
 *     baseline only grows, and a gate whose baseline nobody prunes stops meaning anything.
 *   - **audit could not run** → fail with `didNotRun`, never "no advisories found". An audit that
 *     did not happen is not a clean audit, which is the false green this whole area keeps producing.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import {
  mkdtempSync,
  writeFileSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkAdvisoryBaseline } from "./check-advisory-baseline.js";
import { securityCheckToJson } from "./check-run.js";
import {
  ADVISORY_BASELINE_FILE,
  readBaseline,
  renderBaseline,
  runAudit,
  writeBaseline,
  type Advisory,
} from "./advisory-baseline.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function repo(opts: { baseline?: Advisory[]; lockfile?: string } = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-adv-check-"));
  if (opts.baseline) {
    mkdirSync(join(dir, ".kit"), { recursive: true });
    writeFileSync(join(dir, ADVISORY_BASELINE_FILE), renderBaseline(opts.baseline));
  }
  if (opts.lockfile) writeFileSync(join(dir, opts.lockfile), "");
  return dir;
}

const adv = (id: string, severity: Advisory["severity"]): Advisory => ({
  id,
  package: "p",
  severity,
  title: "t",
});

const oldId = "GHSA-2222-3333-4444";
const newId = "GHSA-5555-6666-7777";

function auditFixture(dir: string, total: number) {
  writeFileSync(
    join(dir, "npm-shrinkwrap.json"),
    JSON.stringify({
      lockfileVersion: 3,
      packages: { "": { name: "fixture" }, "node_modules/reviewed": { version: "1.0.0" } },
    }),
  );
  return (root: string, runner: Parameters<typeof runAudit>[1]) =>
    runAudit(root, {
      ...runner,
      command: [
        process.execPath,
        "-e",
        "process.stdout.write(process.argv[1]); process.exitCode = 1",
        JSON.stringify({
          auditReportVersion: 2,
          vulnerabilities: {
            reviewed: {
              name: "reviewed",
              severity: "high",
              via: [{ severity: "high", url: "https://github.com/advisories/" + newId }],
            },
          },
          metadata: {
            vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0, total: 1 },
            dependencies: { total },
          },
        }),
      ],
    });
}

describe("advisory baseline creation and updates", () => {
  it("allows one same-process writer to create an absent baseline", async (t) => {
    const dir = repo();
    t.after(() => rmTemp(dir));
    const missing = readBaseline(dir);
    assert.equal(missing.status, "missing");
    const changes = [[adv(oldId, "moderate")], [adv(newId, "high")]];
    const results = await Promise.all(
      changes.map((entries) => writeBaseline(dir, entries, missing)),
    );
    assert.deepEqual([...results].sort(), [false, true]);
    assert.equal(
      readFileSync(join(dir, ADVISORY_BASELINE_FILE), "utf8"),
      renderBaseline(changes[results.indexOf(true)]),
    );
  });

  it("preserves a later edit and admits one same-process writer of the current snapshot", async (t) => {
    const dir = repo({ baseline: [adv(oldId, "moderate")] });
    t.after(() => rmTemp(dir));
    const original = readBaseline(dir);
    assert.equal(original.status, "complete");
    const file = join(dir, ADVISORY_BASELINE_FILE);
    const content = renderBaseline([adv(newId, "high"), adv(oldId, "moderate")]);
    writeFileSync(file, content);
    assert.equal(await writeBaseline(dir, [], original), false);
    assert.equal(readFileSync(file, "utf8"), content);

    const current = readBaseline(dir);
    assert.equal(current.status, "complete");
    const changes = [[], [adv(newId, "high")]];
    const results = await Promise.all(
      changes.map((entries) => writeBaseline(dir, entries, current)),
    );
    assert.deepEqual([...results].sort(), [false, true]);
    assert.equal(readFileSync(file, "utf8"), renderBaseline(changes[results.indexOf(true)]));
  });

  it("refuses to create or replace a file when the final audit guard fails", async (t) => {
    const dir = repo();
    t.after(() => rmTemp(dir));
    const file = join(dir, ADVISORY_BASELINE_FILE);
    const missing = readBaseline(dir);
    assert.equal(missing.status, "missing");
    assert.equal(await writeBaseline(dir, [adv(newId, "high")], missing, () => false), false);
    assert.equal(readBaseline(dir).status, "missing");

    const existing = renderBaseline([adv(oldId, "high")]);
    mkdirSync(join(dir, ".kit"), { recursive: true });
    writeFileSync(file, existing);
    const current = readBaseline(dir);
    assert.equal(current.status, "complete");
    assert.equal(await writeBaseline(dir, [adv(newId, "high")], current, () => false), false);
    assert.equal(readFileSync(file, "utf8"), existing);
  });
});

it("preserves an edit made while the final audit guard runs", async (t) => {
  const dir = repo({ baseline: [adv(oldId, "high")] });
  t.after(() => rmTemp(dir));
  const snapshot = readBaseline(dir);
  assert.equal(snapshot.status, "complete");
  const file = join(dir, ADVISORY_BASELINE_FILE);
  const edit = renderBaseline([adv(oldId, "low"), adv(newId, "moderate")]);
  const written = await writeBaseline(dir, [], snapshot, () => {
    writeFileSync(file, edit);
    return true;
  });
  assert.equal(written, false);
  assert.equal(readFileSync(file, "utf8"), edit);
});

it("refuses a baseline destination reached through a relocated project alias", async (t) => {
  const dir = repo();
  t.after(() => rmTemp(dir));
  const project = join(dir, "project");
  const relocated = join(dir, "relocated");
  const alias = join(dir, "alias");
  const linkType = process.platform === "win32" ? "junction" : "dir";
  const original = renderBaseline([adv(oldId, "high")]);
  mkdirSync(join(project, ".kit"), { recursive: true });
  writeFileSync(join(project, ADVISORY_BASELINE_FILE), original);
  symlinkSync(project, alias, linkType);
  const snapshot = readBaseline(alias);
  assert.equal(snapshot.status, "complete");

  renameSync(project, relocated);
  rmSync(alias);
  symlinkSync(relocated, alias, linkType);
  const unrelated = renderBaseline([adv(newId, "high")]);
  mkdirSync(join(project, ".kit"), { recursive: true });
  writeFileSync(join(project, ADVISORY_BASELINE_FILE), unrelated);
  assert.equal(await writeBaseline(alias, [], snapshot), false);
  assert.equal(readFileSync(join(relocated, ADVISORY_BASELINE_FILE), "utf8"), original);
  assert.equal(readFileSync(join(project, ADVISORY_BASELINE_FILE), "utf8"), unrelated);
});

it("refuses staged content changed while the final audit guard runs", async (t) => {
  const dir = repo({ baseline: [adv(oldId, "high")] });
  t.after(() => rmTemp(dir));
  const file = join(dir, ADVISORY_BASELINE_FILE);
  const snapshot = readBaseline(dir);
  assert.equal(snapshot.status, "complete");
  const original = readFileSync(file, "utf8");
  const stagingPrefix = ".advisories-";
  const written = await writeBaseline(dir, [], snapshot, () => {
    const kit = join(dir, ".kit");
    const staging = readdirSync(kit).find((name) => name.startsWith(stagingPrefix));
    assert.ok(staging);
    writeFileSync(join(kit, staging, "content"), renderBaseline([adv(newId, "high")]));
    return true;
  });
  assert.equal(written, false);
  assert.equal(readFileSync(file, "utf8"), original);
  assert.ok(!readdirSync(join(dir, ".kit")).some((name) => name.startsWith(stagingPrefix)));
});

const source = import.meta.url.endsWith(".ts");
const workerLoader = source ? ["--import", import.meta.resolve("tsx")] : [];
const baselineModule = new URL(
  source ? "./advisory-baseline.ts" : "./advisory-baseline.js",
  import.meta.url,
);
const workerScript = `
  import assert from "node:assert/strict";
  import { once } from "node:events";
  import { readBaseline, writeBaseline } from ${JSON.stringify(baselineModule.href)};
  const [dir, entries] = process.argv.slice(1);
  const snapshot = readBaseline(dir);
  assert.equal(snapshot.status, "complete");
  const release = once(process, "message");
  process.send("ready");
  assert.equal((await release)[0], "write");
  const written = await writeBaseline(dir, JSON.parse(entries), snapshot);
  process.send({ written }, () => process.disconnect());
`;

function startWriter(dir: string, entries: Advisory[]) {
  const child = spawn(
    process.execPath,
    [...workerLoader, "--input-type=module", "-e", workerScript, dir, JSON.stringify(entries)],
    {
      cwd: dir,
      env: {
        SystemRoot: process.env.SystemRoot,
        TMPDIR: dir,
        TMP: dir,
        TEMP: dir,
        TSX_DISABLE_CACHE: "1",
      },
      stdio: ["ignore", "ignore", "pipe", "ipc"],
      timeout: 30_000,
    },
  );
  let diagnostics = "";
  assert.ok(child.stderr);
  child.stderr.on("data", (chunk) => {
    diagnostics += String(chunk);
  });
  const closed = once(child, "close");
  const receive = () =>
    Promise.race([
      once(child, "message", { signal: AbortSignal.timeout(30_000) }),
      closed.then(([code, signal]) =>
        assert.fail(`Baseline writer exited early (${code}, ${signal}): ${diagnostics}`),
      ),
    ]);
  const ready = receive();
  void ready.catch(() => {});
  void closed.catch(() => {});
  return {
    ready: async () => assert.equal((await ready)[0], "ready", diagnostics),
    write: async () => {
      const message = receive();
      child.send("write");
      const [result] = await message;
      assert.deepEqual(await closed, [0, null], diagnostics);
      assert.equal(typeof result?.written, "boolean");
      return result.written === true;
    },
    stop: async () => {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await closed.catch(() => {});
    },
  };
}

it(
  "admits one of two processes that observed the same existing baseline",
  { timeout: 35_000 },
  async () => {
    const dir = repo({ baseline: [adv(oldId, "moderate")] });
    const changes = [[], [adv(newId, "high")]];
    const workers: ReturnType<typeof startWriter>[] = [];
    try {
      for (const entries of changes) workers.push(startWriter(dir, entries));
      await Promise.all(workers.map((worker) => worker.ready()));
      const results = await Promise.all(workers.map((worker) => worker.write()));
      assert.deepEqual([...results].sort(), [false, true]);
      assert.equal(
        readFileSync(join(dir, ADVISORY_BASELINE_FILE), "utf8"),
        renderBaseline(changes[results.indexOf(true)]),
      );
    } finally {
      await Promise.all(workers.map((worker) => worker.stop()));
      rmTemp(dir);
    }
  },
);

describe("checkAdvisoryBaseline input states", () => {
  it("skips, naming the command that adopts it, when no baseline is committed", async (t) => {
    const dir = repo({ lockfile: "package-lock.json" });
    t.after(() => rmTemp(dir));
    assert.equal(readBaseline(dir).status, "missing");
    const r = await checkAdvisoryBaseline(dir);
    assert.equal(r.status, "skip");
    assert.match(r.detail, /kit security advisories --accept/);
  });

  it("fails on a malformed existing baseline and preserves its bytes", async (t) => {
    const dir = repo({ baseline: [], lockfile: "package-lock.json" });
    t.after(() => rmTemp(dir));
    const file = join(dir, ADVISORY_BASELINE_FILE);
    const entry = { package: "p", severity: "low", title: "t" };
    for (const contents of [
      '{"advisories":',
      '{"advisories":null}',
      '{"advisories":[]}',
      '{"advisories":{},"advisories":{}}',
      '{"advisories":{},"\\u0061dvisories":{}}',
      '{"advisories":{"GHSA-2222-3333-4444":{"package":"p","severity":"typo","title":""}}}',
      JSON.stringify({ advisories: { [oldId]: entry, [oldId.toLowerCase()]: entry } }),
    ]) {
      writeFileSync(file, contents);
      assert.equal(readBaseline(dir).status, "malformed");
      const result = await checkAdvisoryBaseline(dir, () => {
        assert.fail("an audit must not start for a malformed baseline");
      });
      assert.equal(result.status, "fail");
      assert.equal(result.evidenceStatus, "malformed");
      assert.equal(result.didNotRun, true);
      assert.equal(result.findingSources, undefined);
      assert.match(result.detail, /\.kit\/advisories\.json/);
      assert.equal(readFileSync(file, "utf8"), contents);
    }
  });

  it("treats a directory at the baseline path as unavailable", async (t) => {
    const dir = repo();
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, ADVISORY_BASELINE_FILE), { recursive: true });
    assert.equal(readBaseline(dir).status, "unavailable");
    const result = await checkAdvisoryBaseline(dir);
    assert.equal(result.status, "fail");
    assert.equal(result.evidenceStatus, "unavailable");
  });
});

describe("checkAdvisoryBaseline finding sources", () => {
  it("locates the stale baseline key and keeps the new advisory report-only", async (t) => {
    const dir = repo({ baseline: [] });
    t.after(() => rmTemp(dir));
    const body = [
      "\uFEFF{",
      '  "example": {"advisories": {"GHSA-2222-3333-4444": {}}},',
      '  "\\u0061dvisories": {',
      '    "ghsa-\\u0032222-3333-4444": {"package":"p","severity":"moderate","title":"t"}',
      "  }",
      "}",
    ].join("\r\n");
    writeFileSync(join(dir, ADVISORY_BASELINE_FILE), body);
    const result = securityCheckToJson(await checkAdvisoryBaseline(dir, auditFixture(dir, 1)));
    assert.equal(result.status, "fail");
    assert.equal(result.evidenceStatus, "complete");
    assert.equal(result.hasFindings, true);
    assert.equal(result.scanIncomplete, undefined);
    assert.deepEqual(result.findingSources, [
      {
        severity: "high",
        package: { ecosystem: "npm", name: "reviewed" },
        evidence: {
          status: "missing",
          reported: [{ file: "npm-shrinkwrap.json", pattern: newId }],
        },
      },
      {
        severity: "low",
        package: { ecosystem: "npm", name: "p" },
        evidence: {
          status: "located",
          locations: [{ file: ADVISORY_BASELINE_FILE, line: 4, pattern: oldId }],
        },
      },
    ]);
  });
});

describe("checkAdvisoryBaseline finding sources with incomplete inputs", () => {
  it("retains the readable advisory and withholds stale debt and lockfile attribution on a scope mismatch", async (t) => {
    const dir = repo({ baseline: [adv(oldId, "moderate")] });
    t.after(() => rmTemp(dir));
    const result = await checkAdvisoryBaseline(dir, auditFixture(dir, 2));
    assert.equal(result.evidenceStatus, "partial");
    assert.equal(result.scanIncomplete, true);
    assert.equal(result.hasFindings, true);
    assert.deepEqual(result.findingSources, [
      {
        severity: "high",
        package: { ecosystem: "npm", name: "reviewed" },
        evidence: { status: "missing", reported: [{ pattern: newId }] },
      },
    ]);
  });

  it("reports an unverified audit when the baseline changes during the audit", async (t) => {
    const dir = repo({ baseline: [adv(oldId, "moderate")] });
    t.after(() => rmTemp(dir));
    const audit = auditFixture(dir, 1);
    const result = await checkAdvisoryBaseline(dir, (root, runner) => {
      const result = audit(root, runner);
      writeFileSync(join(dir, ADVISORY_BASELINE_FILE), renderBaseline([adv(newId, "high")]));
      return result;
    });
    assert.equal(result.status, "fail");
    assert.equal(result.evidenceStatus, "stale");
    assert.equal(result.didNotRun, true);
    assert.equal(result.scanIncomplete, true);
    assert.equal(result.hasFindings, true);
    assert.deepEqual(result.findingSources, [
      {
        severity: "high",
        package: { ecosystem: "npm", name: "reviewed" },
        evidence: {
          status: "missing",
          reported: [{ file: "npm-shrinkwrap.json", pattern: newId }],
        },
      },
    ]);
    assert.match(result.detail, /baseline.*changed/i);
  });
});

it("withholds a stale baseline line after same-byte replacement during the audit", async (t) => {
  const dir = repo({ baseline: [adv(oldId, "moderate")] });
  t.after(() => rmTemp(dir));
  const file = join(dir, ADVISORY_BASELINE_FILE);
  const bytes = readFileSync(file);
  const audit = auditFixture(dir, 1);
  const result = await checkAdvisoryBaseline(dir, (root, runner) => {
    const outcome = audit(root, runner);
    renameSync(file, join(dir, "previous-advisories.json"));
    writeFileSync(file, bytes, { flag: "wx" });
    return outcome;
  });
  assert.equal(result.evidenceStatus, "stale");
  assert.equal(result.scanIncomplete, true);
  assert.deepEqual(
    result.findingSources?.map(({ evidence }) => evidence),
    [{ status: "missing", reported: [{ file: "npm-shrinkwrap.json", pattern: newId }] }],
  );
  assert.deepEqual(readFileSync(file), bytes);
});

it("reports actionable retired debt when a complete audit finds no current advisories", async (t) => {
  const dir = repo({ baseline: [adv(oldId, "high")], lockfile: "package-lock.json" });
  t.after(() => rmTemp(dir));
  const result = securityCheckToJson(
    await checkAdvisoryBaseline(dir, () => ({
      advisories: [],
      evidenceStatus: "complete-empty",
      lockfile: "package-lock.json",
      manager: "npm",
    })),
  );
  assert.equal(result.status, "fail");
  assert.equal(result.evidenceStatus, "complete");
  assert.equal(result.hasFindings, true);
  assert.equal(result.scanIncomplete, undefined);
  assert.deepEqual(result.findingSources, [
    {
      severity: "low",
      package: { ecosystem: "npm", name: "p" },
      evidence: {
        status: "located",
        locations: [{ file: ADVISORY_BASELINE_FILE, line: 3, pattern: oldId }],
      },
    },
  ]);
});

describe("checkAdvisoryBaseline without a complete scan", () => {
  it("skips with a reason when there is no lockfile to audit against", async (t) => {
    const dir = repo({ baseline: [adv("GHSA-2222-3333-4444", "high")] });
    t.after(() => rmTemp(dir));
    const r = await checkAdvisoryBaseline(dir);
    assert.equal(r.status, "skip");
    assert.match(r.detail, /no lockfile/);
  });

  it("skips under an air-gap posture rather than pretending the registry answered", async () => {
    const dir = repo({
      baseline: [adv("GHSA-2222-3333-4444", "high")],
      lockfile: "package-lock.json",
    });
    const prev = process.env.KIT_AIRGAP;
    process.env.KIT_AIRGAP = "1";
    try {
      const r = await checkAdvisoryBaseline(dir);
      assert.equal(r.status, "skip");
      assert.match(r.detail, /air-gap/);
    } finally {
      if (prev === undefined) delete process.env.KIT_AIRGAP;
      else process.env.KIT_AIRGAP = prev;
      rmTemp(dir);
    }
  });

  it("fails with didNotRun when the audit itself could not produce a result", async () => {
    // A lockfile for a manager that is not installed here: the command cannot run, and the result
    // must not read as "no advisories".
    const dir = repo({
      baseline: [adv("GHSA-2222-3333-4444", "high")],
      lockfile: "pnpm-lock.yaml",
    });
    const prev = process.env.PATH;
    process.env.PATH = "/nonexistent";
    try {
      const r = await checkAdvisoryBaseline(dir);
      assert.equal(r.status, "fail");
      assert.equal(r.didNotRun, true, "an audit that did not happen is not a clean audit");
    } finally {
      process.env.PATH = prev;
      rmTemp(dir);
    }
  });
});
