import assert from "node:assert/strict";
import { it } from "node:test";
import { catchAuditSource, hasSelfAuditReason } from "./self-audit-annotations.js";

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
