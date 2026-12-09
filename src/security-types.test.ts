import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { SECURITY_CATEGORIES, gateStatus, type SecurityCheckResult } from "./security-types.js";

const base = (overrides: Partial<SecurityCheckResult> = {}): SecurityCheckResult => ({
  category: "dependency",
  name: "sample",
  status: "pass",
  detail: "ok",
  ...overrides,
});

describe("security-types", () => {
  it("lists the five renderable security categories in display order", () => {
    assert.deepEqual(
      [...SECURITY_CATEGORIES],
      ["dependency", "exposure", "supply-chain", "secrets", "governance"],
    );
  });

  it("gateStatus passes pass/fail/skip through unchanged", () => {
    assert.equal(gateStatus(base({ status: "pass" })), "pass");
    assert.equal(gateStatus(base({ status: "fail" })), "fail");
    assert.equal(gateStatus(base({ status: "skip" })), "skip");
  });

  it("gateStatus fails didNotRun warnings by default unless lenient", () => {
    const dnr = base({ status: "warn", didNotRun: true });
    assert.equal(gateStatus(dnr), "fail");
    assert.equal(gateStatus(dnr, { lenient: true }), "warn");
    assert.equal(gateStatus(dnr, { lenient: true, failOnWarning: true }), "fail");
  });

  it("gateStatus keeps finding warnings as warn unless failOnWarning is set", () => {
    const warn = base({ status: "warn" });
    assert.equal(gateStatus(warn), "warn");
    assert.equal(gateStatus(warn, { failOnWarning: true }), "fail");
  });
});
