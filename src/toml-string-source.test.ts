import assert from "node:assert/strict";
import { it } from "node:test";
import { parse } from "smol-toml";
import { markTomlStringValues } from "./toml-string-source.js";

it("marks decoded values, distinguishes occurrences and leaves keys and comments alone", () => {
  const source = [
    '["needle"]',
    '"needle" = "__kit_toml_string_source_0" # "needle"',
    'first = "\\u006eeedle"',
    "second = [",
    "  '''needle'''",
    "]",
  ].join("\r\n");
  const { text, marks } = markTomlStringValues(
    source,
    new Set(["needle"]),
    new Set(["__kit_toml_string_source_0"]),
  );
  const first = "__kit_toml_string_source_1";
  const second = "__kit_toml_string_source_2";
  const parsed = parse(text).needle;
  assert.ok(parsed && typeof parsed === "object" && !Array.isArray(parsed));
  assert.deepEqual(
    { ...parsed },
    { needle: "__kit_toml_string_source_0", first, second: [second] },
  );
  assert.match(text, /# "needle"/);
  assert.deepEqual(
    marks,
    new Map([
      [first, { value: "needle", line: 3 }],
      [second, { value: "needle", line: 5 }],
    ]),
  );
});

it("keeps unselected values and leaves an empty selection unchanged", () => {
  const source = 'value = "leave alone"\n';
  assert.deepEqual(markTomlStringValues(source, new Set(["other"]), new Set()), {
    text: source,
    marks: new Map(),
  });
  assert.deepEqual(markTomlStringValues(source, new Set(), new Set()), {
    text: source,
    marks: new Map(),
  });
});
