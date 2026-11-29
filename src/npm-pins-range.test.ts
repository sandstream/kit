import assert from "node:assert/strict";
import { test } from "node:test";
import { recordedNpmVersionMatches } from "./npm-pins-range.js";

const examples: Record<string, { admits: string[]; excludes: string[] }> = {
  "1.2.3": { admits: ["1.2.3"], excludes: ["1.2.4"] },
  "^1.2.0": { admits: ["1.2.0", "1.9.9"], excludes: ["1.1.9", "2.0.0"] },
  "^0": { admits: ["0.2.9"], excludes: ["1.0.0"] },
  "^0.2.3": { admits: ["0.2.9"], excludes: ["0.2.2", "0.3.0"] },
  "^0.0": { admits: ["0.0.9"], excludes: ["0.1.0"] },
  "^0.0.3": { admits: ["0.0.3"], excludes: ["0.0.2", "0.0.4"] },
  "^0.0.x": { admits: ["0.0.9"], excludes: ["0.1.0"] },
  "~1.2.3": { admits: ["1.2.3", "1.2.4"], excludes: ["1.2.2", "1.3.0"] },
  "~1": { admits: ["1.9.0"], excludes: ["2.0.0"] },
  "1": { admits: ["1.0.0", "1.9.0"], excludes: ["0.9.9", "2.0.0"] },
  "1.2": { admits: ["1.2.0", "1.2.4"], excludes: ["1.1.9", "1.3.0"] },
  "1.x": { admits: ["1.2.3"], excludes: ["2.2.3"] },
  "1.*": { admits: ["1.2.3"], excludes: ["2.2.3"] },
  "=v1.2.X": { admits: ["1.2.3"], excludes: ["1.3.0"] },
  "*": { admits: ["0.0.0", "99.99.99"], excludes: [] },
  ">*": { admits: [], excludes: ["1.2.3"] },
  "> 1.2 <=2.4": { admits: ["1.3.0", "2.4.9"], excludes: ["1.2.9", "2.5.0"] },
  ">=1.2.3 < 2": { admits: ["1.2.3", "1.9.9"], excludes: ["1.2.2", "2.0.0"] },
  "1.2 - 2.4": { admits: ["1.2.0", "2.4.9"], excludes: ["1.1.9", "2.5.0"] },
  "1.2.3 - 2.4.5": { admits: ["1.2.3", "2.4.5"], excludes: ["1.2.2", "2.4.6"] },
  "^1.2.3 || >=3.0.0 <3.2": {
    admits: ["1.3.0", "3.1.9"],
    excludes: ["1.2.2", "2.9.9", "3.2.0"],
  },
};

for (const [spec, { admits, excludes }] of Object.entries(examples)) {
  test(`checks stable npm range ${spec}`, () => {
    for (const version of admits) assert.ok(recordedNpmVersionMatches(spec, version), version);
    for (const version of excludes) assert.ok(!recordedNpmVersionMatches(spec, version), version);
  });
}

test("rejects unsupported range forms, including alternatives with one malformed branch", () => {
  const unsupported = [
    "",
    "latest",
    "npm:alias@^1",
    "file:../fixture",
    "01.2.3",
    "1.x.3",
    "1.2.3.4",
    "> =1.2.3",
    "* || invalid",
    "* ||",
    "|| *",
    "* || 1.2.3-beta",
    "9007199254740992.x",
    "1".repeat(257),
  ];
  for (const spec of unsupported) assert.ok(!recordedNpmVersionMatches(spec, "1.2.3"), spec);
});

test("only accepts canonical numeric stable versions within safe comparison bounds", () => {
  const unsupported = [
    "1.2",
    "01.2.3",
    "v1.2.3",
    "1.2.3\n",
    "1.2.3-beta.1",
    "1.2.3+build.1",
    "9007199254740992.0.0",
  ];
  for (const version of unsupported) assert.ok(!recordedNpmVersionMatches("*", version), version);
  assert.ok(recordedNpmVersionMatches("^9007199254740991.1.0", "9007199254740991.2.3"));
});
