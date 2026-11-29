import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  locateJsonObjectPropertyLines,
  locateJsonPathLines,
  locateJsonPropertyLines,
} from "./json-property-lines.js";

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

describe("locateJsonObjectPropertyLines", () => {
  const path = ["pins", "tool", "platform"];

  it("locates effective nested parents and fields, ignoring deeper or neighboring decoys", () => {
    const source = String.raw`{
  "pins": { "tool": { "platform": { "parent-decoy": true } } },
  "unrelated": { "tool": { "platform": { "outer-decoy": true } } },
  "p\u0069ns": {
    "tool": { "platform": { "tool-decoy": true } },
    "t\u006fol": {
      "platform": { "platform-decoy": true },
      "platf\u006frm": {
        "value": "earlier", "standalone": { "nested-decoy": true },
        "valu\u0065": "effective"
      },
      "other-platform": { "neighbor-decoy": true }
    },
    "other-tool": { "platform": { "neighbor-tool-decoy": true } }
  }
}`;
    assert.deepEqual(
      locateJsonObjectPropertyLines(source, path),
      new Map([
        ["value", 10],
        ["standalone", 9],
      ]),
    );
  });

  it("does not use an older position when the effective path does not name an object", () => {
    assert.equal(
      locateJsonObjectPropertyLines(
        '{"pins":{"tool":{"platform":{"value":1}}},"pins":[{"tool":{"platform":{"decoy":2}}}]}',
        path,
      ),
      undefined,
    );
    assert.equal(
      locateJsonObjectPropertyLines(
        '{"pins":{"tool":{"platform":{"value":1},"platform":null}}}',
        path,
      ),
      undefined,
    );
  });
});

describe("locateJsonPathLines", () => {
  it("uses the effective terminal key and ancestor occurrences across requested paths", () => {
    const source = String.raw`{
  "dependencies": {"discarded": {"version": "1"}, "keep": {"version": "1"}},
  "other": {"dependencies": {"keep": {"version": "9"}}},
  "dependenc\u0069es": {
    "keep": {"version": "earlier"},
    "k\u0065ep": {
      "version": "old",
      "versi\u006fn": "effective",
      "\"extra": [],
      "nested": {"leaf": {"value": true}}
    },
    "array": [{"0": {"version": "hidden"}}, {"version": "hidden"}],
    "overwritten": {"version": "old"},
    "overwritten": false,
    "sibling": {"version": null}
  },
  "rootArray": [{"0": {"leaf": 3}}],
  "gone": {"version": "old"},
  "gone": null,
  "effective": {"path": {"version": "old"}},
  "effective": {"path": {"else": 2}},
  "0": {"version": "valid"}
}`;
    const cases: [readonly string[], number | undefined][] = [
      [["dependencies", "keep", "version"], 8],
      [["dependencies", "keep"], 6],
      [["dependencies"], 4],
      [["dependencies", "discarded", "version"], undefined],
      [["dependencies", "sibling", "version"], 15],
      [["dependencies", "overwritten"], 14],
      [["dependencies", "overwritten", "version"], undefined],
      [["gone"], 19],
      [["gone", "version"], undefined],
      [["effective", "path", "version"], undefined],
      [["effective", "path", "else"], 21],
      [["rootArray", "0", "leaf"], undefined],
      [["dependencies", "array", "0", "version"], undefined],
      [["dependencies", "keep", '"extra'], 9],
      [["dependencies", "keep", "nested", "leaf", "value"], 10],
      [["0", "version"], 22],
      [["dependencies", "keep", "version"], 8],
    ];
    assert.deepEqual(
      locateJsonPathLines(
        source,
        cases.map(([path]) => path),
      ),
      cases.map(([, line]) => line),
    );
  });
});

describe("locateJsonPathLines input handling", () => {
  it("retains existing explicit array index behavior without treating arrays as path objects", () => {
    const source = '{\n"list": [ {"name": "first"},\n {"name": "second"} ]\n}';
    assert.deepEqual(
      locateJsonPropertyLines(source, ["list"], { includeArrayObjects: true })?.get("list"),
      new Map([
        ["0", 2],
        ["1", 3],
      ]),
    );
    assert.deepEqual(
      locateJsonPathLines(source, [["list"], ["list", "0"], ["list", "0", "name"]]),
      [2, undefined, undefined],
    );
  });

  it("counts mixed physical line endings at the key, including whitespace before the colon", () => {
    const source = '\r{\r\n"deps"\r:\n{\r\n"first"\r: 1,\n"second": 2\r}\r}';
    assert.deepEqual(
      locateJsonPathLines(source, [["deps", "first"], ["deps", "second"], ["deps"]]),
      [6, 8, 3],
    );
  });

  it("accepts paths up to 128 keys and gives no line for empty or longer paths", () => {
    const path = Array.from({ length: 129 }, (_, index) => `key${index}`);
    const source = path.reduceRight((value, key) => `{ ${JSON.stringify(key)}: ${value} }`, "true");
    assert.deepEqual(locateJsonPathLines(source, [path.slice(0, 128), [], path]), [
      1,
      undefined,
      undefined,
    ]);
    assert.deepEqual(locateJsonPathLines(source, []), []);
  });

  it("rejects malformed documents and valid values without an object root", () => {
    for (const source of ['{"one": {"two": 1},}', '{"one": 1} trailing', '[{"one": 1}]', "null"]) {
      assert.equal(locateJsonPathLines(source, [["one", "two"]]), undefined);
    }
  });
});

describe("locateJsonPathLines array positions", () => {
  it("locates nested object openings and keeps array indexes distinct from object keys", () => {
    const source = [
      "{",
      '  "components": [',
      "    42,",
      "    {",
      '      "components": [',
      '        "deferred",',
      '        { "0": { "name": "literal key" }, "name": "nested" }',
      "      ]",
      "    },",
      '    [{ "name": "inside an unrequested array" }],',
      '    { "name": "sibling" }',
      "  ],",
      '  "0": { "name": "zero key" }',
      "}",
    ].join("\r\n");
    const cases: [readonly (number | string)[], number | undefined][] = [
      [["components", 0], undefined],
      [["components", 1], 4],
      [["components", 1, "components", 0], undefined],
      [["components", 1, "components", 1], 7],
      [["components", 1, "components", 1, "0"], 7],
      [["components", 1, "components", 1, 0], undefined],
      [["components", 1, 0], undefined],
      [["components", 2], undefined],
      [["components", 2, 0], undefined],
      [["components", 3], 11],
      [["components", "1"], undefined],
      [["0", "name"], 13],
      [[0], undefined],
    ];
    assert.deepEqual(
      locateJsonPathLines(
        source,
        cases.map(([path]) => path),
      ),
      cases.map(([, line]) => line),
    );
    assert.deepEqual(
      locateJsonPropertyLines(source, ["components"], { includeArrayObjects: true }),
      new Map([
        [
          "components",
          new Map([
            ["1", 4],
            ["3", 11],
          ]),
        ],
      ]),
    );
  });
});

describe("locateJsonPathLines array string positions", () => {
  it("locates string elements in the effective array when requested", () => {
    const source = [
      "{",
      '  "rules": ["overwritten"],',
      '  "r\\u0075les": [',
      "    42,",
      '    "repeat",',
      '    ["nested"],',
      '    {"name": "object"},',
      '    "repeat"',
      "  ]",
      "}",
    ].join("\r\n");
    const paths = [
      ["rules", 0],
      ["rules", 1],
      ["rules", 2],
      ["rules", 2, 0],
      ["rules", 3],
      ["rules", 3, "name"],
      ["rules", 4],
    ];
    assert.deepEqual(locateJsonPathLines(source, paths, { includeArrayStrings: true }), [
      undefined,
      5,
      undefined,
      undefined,
      7,
      7,
      8,
    ]);
    assert.deepEqual(locateJsonPathLines(source, paths), [
      undefined,
      undefined,
      undefined,
      undefined,
      7,
      7,
      undefined,
    ]);
  });
});

describe("locateJsonPathLines array boundaries", () => {
  it("does not attach later nested array entries to an earlier array field", () => {
    const paths = [
      ["list", 0, "things", 0],
      ["list", 1],
      ["list", 2],
    ];
    const empty = '{\n"list": [\n  {"things": []},\n  [[{}]],\n  {}\n]\n}';
    const located = '{\n"list": [\n  {"things": [{}]},\n  [[{}]],\n  {}\n]\n}';
    assert.deepEqual(locateJsonPathLines(empty, paths), [undefined, undefined, 5]);
    assert.deepEqual(locateJsonPathLines(located, paths), [3, undefined, 5]);
  });

  it("drops numeric descendants when a duplicate parent replaces the array with an object", () => {
    const source = '{\n"list": [{}],\n"l\\u0069st": {"0": {}}\n}';
    assert.deepEqual(
      locateJsonPathLines(source, [
        ["list", 0],
        ["list", "0"],
      ]),
      [undefined, 3],
    );
  });

  it("counts numeric indexes toward the 128-segment depth limit", () => {
    const path = Array.from({ length: 64 }, (_, index) => [`key${index}`, 0]).flat();
    const source = path.reduceRight<string>(
      (value, key) =>
        typeof key === "number" ? `[${value}]` : `{ ${JSON.stringify(key)}: ${value} }`,
      '{"last":true}',
    );
    assert.deepEqual(locateJsonPathLines(source, [path, [...path, "last"]]), [1, undefined]);
  });
});
