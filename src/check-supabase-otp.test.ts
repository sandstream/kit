/** What a guess at an emailed sign-in code costs, read from supabase/config.toml. */
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkSupabaseSignInCodes, guessChance } from "./check-supabase-otp.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

let root: string;
const row = (toml: string) => {
  writeFileSync(join(root, "supabase", "config.toml"), toml);
  return checkSupabaseSignInCodes(root);
};

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "kit-otp-"));
  mkdirSync(join(root, "supabase"));
});
afterEach(() => rmTemp(root));

describe("checkSupabaseSignInCodes", () => {
  it("says what 1,000 addresses get out of the defaults, and what eight digits change", async () => {
    assert.equal(guessChance(6, 3600, 30), 0.36);
    const result = await row("[auth]\nenabled = true\n");
    assert.deepEqual([result?.status, result?.severity], ["warn", "low"]);
    assert.match(result?.detail ?? "", /1000 addresses can try 36% of all codes/);
    assert.match(result?.detail ?? "", /hosted project can differ/);
    assert.match(result?.suggestion ?? "", /8 digits here: 0\.36%/);
  });

  it("rates a raised limit or a longer life higher, and passes a long code", async () => {
    const raised = await row("[auth.rate_limit]\ntoken_verifications = 100000\n");
    assert.deepEqual([raised?.status, raised?.severity], ["warn", "medium"]);
    assert.equal((await row("[auth.email]\notp_expiry = 86400\n"))?.severity, "medium");
    assert.equal((await row("[auth.email]\notp_length = 8\n"))?.status, "pass");
    const both = "[auth.email]\notp_length = 8\n[auth.rate_limit]\ntoken_verifications = 100000\n";
    assert.equal((await row(both))?.status, "warn", "length does not make up for no limit");
  });

  it("has no row without the file or with email sign-up off, and never passes a broken file", async () => {
    assert.equal(await checkSupabaseSignInCodes(root), null);
    assert.equal(await row("[auth]\nenabled = false\n"), null);
    assert.equal(await row("[auth.email]\nenable_signup = false\n"), null);
    const broken = await row("[auth\n");
    assert.deepEqual([broken?.status, broken?.didNotRun], ["warn", true]);
  });
});
