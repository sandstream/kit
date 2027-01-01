/**
 * The company overview never calls something fine that is unfinished, unproved, dated in the future
 * or unreadable. Each case below was shown as `ok`, or stopped the command, before the fix.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { ed25519Fingerprint } from "./check-attestation.js";
import { issueGateProbe, readGateProbeRecords, recordGateProbeRefusal } from "./gate-probe.js";
import { buildGateProofOverview } from "./gate-probe-status.js";
import { loadOrCreateIdentity } from "./identity.js";
import { publishProofBundle } from "./proof-folder.js";
import { formatCompanyProofOverview, readCompanyProofOverview } from "./proof-overview.js";
import {
  buildReviewReceipt,
  signReviewReceiptEd25519,
  type ReviewReceipt,
} from "./review-receipt.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const T0 = Date.parse("2027-01-01T12:00:00.000Z");
const HEAD = "a".repeat(40);
const KIT = "7.16.0";

function receipt(change: (r: ReviewReceipt) => void): ReviewReceipt {
  const r = buildReviewReceipt({
    repo: "o/r",
    pr: 7,
    localHead: HEAD,
    remoteHead: HEAD,
    baseBranch: "main",
    baseHead: HEAD,
    policyBranch: "main",
    policyHead: HEAD,
    createdAt: new Date(T0).toISOString(),
    gate: { command: "kit review --receipt", exitCode: 0, stdout: "", stderr: "" },
    checks: [{ name: "linux", status: "COMPLETED", conclusion: "SUCCESS", url: "" }],
    threads: [],
    changedPaths: [],
    protectedPaths: [],
    notChecked: [],
  });
  change(r);
  return r;
}

interface Company {
  dir: string;
  publish(change?: (r: ReviewReceipt) => void, setup?: (repo: string) => void): string;
  status(): { status: string; gaps: string[] };
}

/** A company folder with one trusted computer, whose Claude Code gate was proved at T0. */
function withCompany(run: (c: Company) => void): void {
  const root = mkdtempSync(join(tmpdir(), "kit-overview-"));
  const dir = join(root, "company");
  const identityDir = join(root, "id");
  const repo = join(root, "repo");
  const proofFile = join(root, "proofs.jsonl");
  for (const d of [dir, repo]) mkdirSync(d);
  const key = ed25519Fingerprint(loadOrCreateIdentity(identityDir).identity.publicKey);
  writeFileSync(join(root, "reader-keys.json"), JSON.stringify({ keys: [key] }));
  const at = { file: proofFile, cwd: repo, home: root, env: {}, kitVersion: KIT, nowMs: T0 };
  const payload = { hook_event_name: "PreToolUse", permission_mode: "default" };
  recordGateProbeRefusal(issueGateProbe(at).code, { ...at, payload });
  try {
    run({
      dir,
      publish(change = () => {}, setup = () => {}) {
        setup(repo);
        const signed = signReviewReceiptEd25519(receipt(change), { identityDir });
        writeFileSync(join(repo, "r.json"), JSON.stringify(signed));
        const opts = { companyDir: dir, identityDir, proofFile, receiptFile: "r.json" };
        return publishProofBundle({
          ...opts,
          cwd: repo,
          home: root,
          env: {},
          kitVersion: KIT,
          machineName: "mac",
          nowMs: T0,
        }).path;
      },
      status: () =>
        readCompanyProofOverview(dir, {
          trustedKeysFile: join(root, "reader-keys.json"),
          nowMs: T0 + 1000,
        }).entries[0]!,
    });
  } finally {
    rmTemp(root);
  }
}

describe("company overview: what is not fine is not shown as ok", () => {
  it("shows ok for a finished review with a fresh proof", () =>
    withCompany((c) => {
      c.publish();
      assert.deepEqual([c.status().status, c.status().gaps], ["ok", []]);
    }));

  const cases: Array<[string, (r: ReviewReceipt) => void, string, RegExp]> = [
    ["an interrupted review", (r) => (r.run_status = "interrupted"), "gaps", /interrupted/],
    ["a run of the gate alone", (r) => (r.gate_only = true), "gaps", /was not reviewed/],
    ["no not-checked list", (r) => delete r.not_checked, "gaps", /does not say what was not/],
    [
      "a receipt from the future",
      (r) => (r.created_at = "2036-01-01T00:00:00.000Z"),
      "unverifiable",
      /future/,
    ],
  ];
  for (const [name, change, status, gap] of cases) {
    it(`flags ${name}`, () =>
      withCompany((c) => {
        c.publish(change);
        assert.equal(c.status().status, status);
        assert.match(c.status().gaps.join("\n"), gap);
      }));
  }

  it("names an agent that is set up but never proved, beside one that is proved", () =>
    withCompany((c) => {
      c.publish(undefined, (repo) => {
        mkdirSync(join(repo, ".codex"));
        writeFileSync(join(repo, ".codex", "hooks.json"), "{}");
      });
      assert.equal(c.status().status, "gaps");
      assert.match(c.status().gaps.join("\n"), /never proved \(codex/);
    }));

  it("calls a gate proof dated ahead of the clock stale", () =>
    withCompany((c) => {
      c.publish();
      const file = join(dirname(c.dir), "proofs.jsonl");
      const overview = buildGateProofOverview(readGateProbeRecords(file), {
        cwd: join(dirname(c.dir), "repo"),
        home: dirname(c.dir),
        env: {},
        currentKitVersion: KIT,
        nowMs: T0 - 86_400_000,
      });
      const claude = overview.entries.find((e) => e.harness === "claude-code");
      assert.equal(claude?.status, "stale");
      assert.ok(claude?.stale_reasons.includes("dated-in-the-future"));
    }));
});

describe("company overview: files others can write", () => {
  it("lists a bundle that is not an object, and still lists the rest", () =>
    withCompany((c) => {
      const good = c.publish();
      writeFileSync(join(dirname(good), "zz.json"), "null");
      const entries = readCompanyProofOverview(c.dir, {
        trustedKeysFile: join(dirname(c.dir), "reader-keys.json"),
        nowMs: T0 + 1000,
      }).entries;
      assert.deepEqual(
        entries.map((e) => e.status),
        ["ok", "unverifiable"],
      );
    }));

  it("prints no control codes or line breaks from a bundle", () =>
    withCompany((c) => {
      const bad = join(c.dir, "machines", "x");
      mkdirSync(bad, { recursive: true });
      const project = "p\u001b[2K\r\n  ✓ ok  mac · o/r";
      writeFileSync(join(bad, "x.json"), JSON.stringify({ machine: "m", project }));
      const text = formatCompanyProofOverview(
        readCompanyProofOverview(c.dir, {
          trustedKeysFile: join(dirname(c.dir), "reader-keys.json"),
          nowMs: T0,
        }),
      );
      assert.ok(!text.includes("\u001b") && !text.includes("\r"));
      assert.equal(text.split("\n").filter((l) => l.startsWith("  ✓ ok")).length, 0);
    }));

  it(
    "replaces a link planted at the bundle's name instead of writing through it",
    { skip: process.platform === "win32" && "creating a symlink needs a privilege on Windows" },
    () =>
      withCompany((c) => {
        const path = c.publish();
        const victim = join(dirname(c.dir), "victim.txt");
        writeFileSync(victim, "mine");
        rmSync(path);
        symlinkSync(victim, path);
        c.publish();
        assert.equal(readFileSync(victim, "utf8"), "mine");
        assert.equal(lstatSync(path).isSymbolicLink(), false);
        assert.deepEqual(
          readdirSync(dirname(path)).filter((f) => f.endsWith(".tmp")),
          [],
        );
      }),
  );

  it("does not trust a key that someone added to a list inside the folder", () =>
    withCompany((c) => {
      const path = c.publish();
      const { public_key } = JSON.parse(readFileSync(path, "utf8")) as { public_key: string };
      writeFileSync(join(c.dir, "trusted-keys.json"), JSON.stringify({ keys: [public_key] }));
      const trustedKeysFile = join(dirname(c.dir), "none.json");
      const overview = readCompanyProofOverview(c.dir, { nowMs: T0 + 1000, trustedKeysFile });
      assert.equal(overview.entries[0]?.status, "unverifiable");
      const text = formatCompanyProofOverview(overview);
      assert.match(text, /trusted-keys\.json is not used/);
      assert.ok(text.includes(ed25519Fingerprint(public_key)), "shows the key to compare");
    }));
});
