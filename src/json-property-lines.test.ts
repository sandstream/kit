import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { locateJsonPropertyLines } from "./json-property-lines.js";

describe("locateJsonPropertyLines", () => {
  it("locates only direct properties and decodes their names", () => {
    const source = String.raw`{
  "deps\u0041": {
    "pack\u0061ge": { "lookalike": "{" },
    "@scope/a\"b": ": [ \"not a key\" ]",
    "space\\name": false
  },
  "ignore": { "depsA": { "hidden": true } },
  "depsB": {
    "other": [ { "nested": true } ]
  },
  "list": [ { "array-property": true } ]
}`;

    assert.deepEqual(
      locateJsonPropertyLines(source, ["depsA", "depsB", "list", "absent"]),
      new Map([
        [
          "depsA",
          new Map([
            ["package", 3],
            ['@scope/a"b', 4],
            ["space\\name", 5],
          ]),
        ],
        ["depsB", new Map([["other", 9]])],
      ]),
    );
  });

  it("uses the final section and field, including non-object section overrides", () => {
    const source = String.raw`{
  "deps": { "inactive": false },
  "disable": { "obsolete": 0 },
  "d\u0065ps": {
    "same": "old", "separate": 1,
    "s\u0061me": "current"
  },
  "disable": null,
  "empty": {}
}`;

    assert.deepEqual(
      locateJsonPropertyLines(source, ["disable", "deps", "empty"]),
      new Map([
        [
          "deps",
          new Map([
            ["same", 6],
            ["separate", 5],
          ]),
        ],
        ["empty", new Map()],
      ]),
    );
  });
});

describe("locateJsonPropertyLines input handling", () => {
  it("counts CRLF and bare CR as one physical line break each", () => {
    const source = '\r{\r\n"deps"\r:\n{\r\n"first"\r: 1,\n"second": 2\r}\r}';
    assert.deepEqual(
      locateJsonPropertyLines(source, ["deps"])?.get("deps"),
      new Map([
        ["first", 6],
        ["second", 8],
      ]),
    );
  });

  it("rejects malformed documents and non-object roots", () => {
    for (const source of [
      '{"deps":{"valid":1},}',
      '{"deps":{"valid":1}} trailing',
      String.raw`{"deps":{"\q":1}}`,
      '[{"deps":{"valid":1}}]',
      JSON.stringify('{"deps":{}}'),
      "null",
    ]) {
      assert.equal(locateJsonPropertyLines(source, ["deps"]), undefined);
    }
  });
});
