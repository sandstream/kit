import assert from "node:assert/strict";
import { it } from "node:test";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SELF_AUDIT_RULES } from "./self-audit.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import {
  catchAuditSource,
  catchFalseGreenLines,
  hasSelfAuditReason,
} from "./self-audit-annotations.js";

it("accepts only the complete requested annotation with a reason", () => {
  const prefix = "kit-self-audit: operator-run";
  assert.equal(hasSelfAuditReason(prefix, "operator-run"), false);
  assert.equal(hasSelfAuditReason(prefix + ": short", "operator-run"), false);
  assert.equal(hasSelfAuditReason(prefix + "-other: Manual review.", "operator-run"), false);
  assert.equal(hasSelfAuditReason(prefix + ": Manual review.", "operator-run"), true);
});

it("preserves physical offsets and records only a line comment", () => {
  const note = "// kit-self-audit: allow-catch-success: Verified cached result.";
  const source = 'const example = "' + note + '";\r\n/*\r\n' + note + "\r\n*/\r\n" + note;
  const { code, structure, justified } = catchAuditSource(source);
  assert.equal(code.length, source.length);
  assert.equal(structure.length, source.length);
  assert.deepEqual(justified, [source.lastIndexOf(note)]);
});

it("leaves catch findings visible when the exception has no valid comment reason", () => {
  for (const marker of [
    "// kit-self-audit: allow-catch-success",
    "// kit-self-audit: allow-catch-success:    ",
    "// kit-self-audit: allow-catch-success: throw",
    'const note = "// kit-self-audit: allow-catch-success: Cached result";',
    "/*\n    // kit-self-audit: allow-catch-success: Documentation within a block.\n    */",
    "const note = `\n    // kit-self-audit: allow-catch-success: Stored as template text.\n    `;",
  ]) {
    const src = `function verify() {
  try {
    return verifyFresh();
  } catch {
    ${marker}
    return { status: "pass" };
  }
}`;
    assert.deepEqual(catchFalseGreenLines(src), [4], marker);
  }
});

it("requires a catch exception to appear before the end of that catch", () => {
  const res = catchFalseGreenLines(
    `function verify() {
  try { return verifyFresh(); } catch { return { ok: true }; }
  // kit-self-audit: allow-catch-success: This comment is outside the catch.
}`,
  );
  assert.deepEqual(res, [2]);
});

it("requires a reason in a real workflow comment on the finding line", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kit-r1-reason-"));
  t.after(() => rmTemp(dir));
  const wf = join(dir, ".github", "workflows");
  mkdirSync(wf, { recursive: true });
  writeFileSync(
    join(wf, "fixture.yml"),
    [
      "jobs:",
      "  fixture:",
      "    steps:",
      "      - run: echo optional || true # kit-self-audit: allow-continue-on-error",
      "      - run: echo optional || true # kit-self-audit: allow-continue-on-error: short",
      '      - run: "echo # kit-self-audit: allow-continue-on-error: quoted text" || true',
      "      - run: echo optional || true # kit-self-audit: allow-continue-on-error: Diagnostic output only.",
      "        continue-on-error: true # kit-self-audit: allow-continue-on-error",
    ].join("\n"),
  );
  const rule = SELF_AUDIT_RULES.find(({ id }) => id === "R1-fail-open-ci");
  assert.ok(rule);
  const res = rule.run({ repoRoot: dir, sources: [], pkgJson: {} });
  assert.deepEqual(
    res.map(({ status, files }) => [status, files?.[0]]),
    [
      ["fail", ".github/workflows/fixture.yml:4"],
      ["fail", ".github/workflows/fixture.yml:5"],
      ["fail", ".github/workflows/fixture.yml:6"],
      ["warn", ".github/workflows/fixture.yml:8"],
    ],
  );
});
