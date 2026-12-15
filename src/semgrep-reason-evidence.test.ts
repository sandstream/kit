import assert from "node:assert/strict";
import { it } from "node:test";
import {
  semgrepMarkCandidates,
  semgrepReasonTargetSchema,
  verifiedSemgrepReasonLine,
} from "./semgrep-reason-evidence.js";

const target = {
  file: "src/sample.ts",
  rule: "fixture.rule",
  line: 2,
  column: 1,
  endLine: 2,
  endColumn: 10,
};
const comment = "// nosemgrep: fixture.rule -- Reviewed for the caf\u00e9 fixture";
const cst = 'comment:\n"// nosemgrep: fixture.rule -- Reviewed for the caf\\195\\169 fixture"\n';

it("matches the exact preceding comment token from the retained source", () => {
  assert.equal(verifiedSemgrepReasonLine(comment + "\r\nlet x = 0;\n", target, cst), 1);
  const python = "# nosemgrep: fixture.rule -- Ordinary reason";
  assert.equal(
    verifiedSemgrepReasonLine(
      python + "\nx = 0\n",
      { ...target, file: "sample.py" },
      `comment:\n"${python}"\n`,
    ),
    1,
  );
});

it("leaves ambiguous, missing and unsupported comments unverified", () => {
  assert.equal(verifiedSemgrepReasonLine(comment + "\nlet x = 0;", target, ""), undefined);
  assert.equal(verifiedSemgrepReasonLine(comment + "\nlet x = 0;", target, cst + cst), undefined);
  assert.equal(
    verifiedSemgrepReasonLine(comment + "\nlet x = 0;\n" + comment, target, cst),
    undefined,
  );
  assert.equal(
    verifiedSemgrepReasonLine(comment + "\nlet x = 0;", { ...target, rule: "other.rule" }, cst),
    undefined,
  );
  assert.equal(
    verifiedSemgrepReasonLine(comment + "\nlet x = 0; // nosemgrep", target, cst),
    undefined,
  );
  assert.equal(
    verifiedSemgrepReasonLine(comment + "\nlet x = 0;", target, "ERROR:\n" + cst),
    undefined,
  );
});

it("requires a relative supported file and full finding coordinates", () => {
  assert.equal(semgrepReasonTargetSchema.safeParse(target).success, true);
  for (const value of [
    { file: "../other.ts" },
    { file: "/outside.ts" },
    { file: "src/main.rs" },
    { endColumn: undefined },
  ]) {
    assert.equal(semgrepReasonTargetSchema.safeParse({ ...target, ...value }).success, false);
  }
});

it("keeps a marked occurrence unverified when its full identity repeats", () => {
  const { file, rule, ...span } = target;
  const observation = {
    ...span,
    id: rule,
    marked: true,
    reasonEligible: true,
    source: {
      status: "located" as const,
      locations: [{ file, line: span.line, pattern: rule }] as [
        { file: string; line: number; pattern: string },
      ],
    },
  };
  assert.deepEqual(semgrepMarkCandidates([observation])[0]?.target, target);
  const candidates = semgrepMarkCandidates([observation, { ...observation, marked: false }]);
  assert.equal(candidates.length, 1);
  assert.equal(candidates[0]?.target, undefined);
  assert.equal(candidates[0]?.mark.status, "unverified");
});
