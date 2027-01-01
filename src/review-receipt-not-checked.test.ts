import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { issueGateProbe, readGateProbeRecords, recordGateProbeRefusal } from "./gate-probe.js";
import { buildNotCheckedList, detectExpectedPlatforms } from "./review-receipt-not-checked.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("buildNotCheckedList (step 2b)", () => {
  it("produces all five gaps automatically from facts without a person writing them", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-nc-gaps-"));
    try {
      const proofFile = join(dir, "gate-proofs.jsonl");
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");
      const issued = issueGateProbe({ file: proofFile, cwd: dir, kitVersion: "7.16.0", nowMs: t0 });
      recordGateProbeRefusal(issued.code, {
        file: proofFile,
        cwd: dir,
        home: dir,
        env: {},
        kitVersion: "7.16.0",
        nowMs: t0 + 1000,
      });

      const items = buildNotCheckedList({
        checks: [
          { name: "linux shard 1/6", status: "COMPLETED", conclusion: "SUCCESS", url: "" },
          { name: "windows shard 1/8", status: "COMPLETED", conclusion: "SKIPPED", url: "" },
        ],
        localChecks: [
          {
            stage: "check",
            name: "semgrep",
            status: "warn",
            detail: "semgrep not installed",
            didNotRun: true,
          },
          { stage: "adr", name: "adr", status: "skip", detail: "no enforced ADRs" },
        ],
        localPlatform: "darwin",
        expectedPlatforms: ["linux", "darwin", "win32"],
        gateProofs: readGateProbeRecords(proofFile),
        folder: dir,
        kitVersion: "7.16.0",
        // 8 days later -> proof is stale!
        nowMs: t0 + 8 * 86_400_000,
        reviews: [{ author: "sandstream-kit-reviewer", state: "APPROVED", isBot: true }],
        prAuthor: "alice",
      });

      const categories = new Set(items.filter((i) => i.kind === "gap").map((i) => i.category));
      assert.ok(categories.has("skipped-checks"), "flags skipped CI and local checks");
      assert.ok(categories.has("missing-tools"), "flags missing tools / didNotRun checks");
      assert.ok(categories.has("platforms-not-run"), "flags platforms that did not run in CI");
      assert.ok(categories.has("gate-without-fresh-proof"), "flags stale/missing gate proof");
      assert.ok(categories.has("no-human-review"), "flags bot-only / absent human approval");
      assert.ok(items.some((i) => i.category === "platforms-not-run" && i.subject === "Windows"));
      assert.ok(items.some((i) => i.category === "platforms-not-run" && i.subject === "macOS"));
    } finally {
      rmTemp(dir);
    }
  });
});

describe("buildNotCheckedList: clean, unobservable and workflows (step 2b)", () => {
  it("reports zero gaps when all five areas have fresh evidence, and names unobservable inputs", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-nc-clean-"));
    try {
      const proofFile = join(dir, "gate-proofs.jsonl");
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");
      const issued = issueGateProbe({ file: proofFile, cwd: dir, kitVersion: "7.16.0", nowMs: t0 });
      recordGateProbeRefusal(issued.code, {
        file: proofFile,
        cwd: dir,
        home: dir,
        env: {},
        kitVersion: "7.16.0",
        nowMs: t0 + 1000,
      });

      const clean = buildNotCheckedList({
        checks: [
          { name: "linux shard 1/6", status: "COMPLETED", conclusion: "SUCCESS", url: "" },
          { name: "windows shard 1/8", status: "COMPLETED", conclusion: "SUCCESS", url: "" },
          { name: "macos-darwin", status: "COMPLETED", conclusion: "SUCCESS", url: "" },
        ],
        localChecks: [{ stage: "check", name: "semgrep", status: "pass", detail: "0 findings" }],
        localPlatform: "darwin",
        expectedPlatforms: ["linux", "darwin", "win32"],
        gateProofs: readGateProbeRecords(proofFile),
        folder: dir,
        kitVersion: "7.16.0",
        nowMs: t0 + 2 * 86_400_000,
        reviews: [{ author: "bob", state: "APPROVED" }],
        prAuthor: "alice",
      });
      assert.deepEqual(clean, []);

      const unobservable = buildNotCheckedList({ checks: [] });
      assert.ok(unobservable.every((i) => i.kind === "unobservable"));
      assert.ok(unobservable.some((i) => i.category === "skipped-checks"));
      assert.ok(unobservable.some((i) => i.category === "missing-tools"));
      assert.ok(unobservable.some((i) => i.category === "gate-without-fresh-proof"));
      assert.ok(unobservable.some((i) => i.category === "no-human-review"));
    } finally {
      rmTemp(dir);
    }
  });

  it("detects expected OS platforms from .github/workflows", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-nc-wf-"));
    try {
      mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
      writeFileSync(join(dir, ".github", "workflows", "ci.yml"), "runs-on: ubuntu-latest\n");
      writeFileSync(join(dir, ".github", "workflows", "win.yml"), "runs-on: windows-latest\n");
      assert.deepEqual(detectExpectedPlatforms(dir), ["linux", "win32"]);
    } finally {
      rmTemp(dir);
    }
  });
});
