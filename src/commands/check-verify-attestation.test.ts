/**
 * `kit check verify-attestation` must say what a green receipt does not prove.
 *
 * kit-research `lean-kernel-checker-diversity-vs-kit` measured two osv-scanner stubs, 1.9.0 and
 * 2.2.4, producing identical receipts once timestamp and signature were removed: `scanners_ran`
 * holds only `id` and `status`. A verdict from a scanner version known to be broken reads the same
 * as one from its fixed successor, so the verify output names that limit next to the verdict.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildAttestationPayload,
  ed25519Fingerprint,
  signAttestation,
} from "../check-attestation.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");

describe("kit check verify-attestation names what the receipt does not record", () => {
  it("a verified receipt says it holds no scanner, rule-pack or database versions", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-verify-att-"));
    t.after(() => rmTemp(dir));
    const att = await signAttestation(
      buildAttestationPayload({
        command: "check",
        kitVersion: "7.6.0",
        overallOk: true,
        results: { passed: 1, failed: 0, warnings: 0, skipped: 0 },
        scannersRan: [{ id: "osv-scanner (deps)", status: "pass" }],
        timestamp: "2026-11-28T00:00:00.000Z",
      }),
      { dir, preferEd25519: true },
    );
    const file = join(dir, "receipt.json");
    writeFileSync(file, JSON.stringify(att));
    const home = join(dir, ".home");
    const r = spawnSync(
      process.execPath,
      [CLI, "check", "verify-attestation", file, "--key", ed25519Fingerprint(att.public_key!)],
      {
        cwd: dir,
        env: { ...process.env, HOME: home, USERPROFILE: home, KIT_NO_UPDATE_CHECK: "1" },
        encoding: "utf-8",
        timeout: 60_000,
      },
    );
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /attestation verified/);
    assert.match(
      r.stdout,
      /records each scanner's id and status only, not its version, rule pack or advisory database/,
    );
  });
});
