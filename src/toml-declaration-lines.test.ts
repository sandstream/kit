import assert from "node:assert/strict";
import { it } from "node:test";
import { parse } from "smol-toml";
import { tomlDeclarationLines } from "./toml-declaration-lines.js";

const allow = ["licenses", "allow"];

it("locates keyed entries in the selected table instead of equal declarations elsewhere", () => {
  const content = [
    "[other]",
    '"fixture-one" = { license = "MIT" }',
    "",
    "[licenses.allow]",
    '"fixture-one" = { license = "MIT" }',
    "",
    "[licenses.allow.'@scope/fixture-two']",
    'license = "MIT"',
  ].join("\r\n");
  assert.deepEqual(
    tomlDeclarationLines(content, parse(content), allow),
    new Map([
      ["fixture-one", 5],
      ["@scope/fixture-two", 7],
    ]),
  );
});

it("locates inline keys and withholds a line when no declaration key can be proved", () => {
  const inline = 'licenses = { allow = { "fixture" = { license = "MIT" } } }';
  assert.deepEqual(tomlDeclarationLines(inline, parse(inline), allow), new Map([["fixture", 1]]));

  const dotted = 'licenses.allow.fixture.license = "MIT"';
  assert.equal(tomlDeclarationLines(dotted, parse(dotted), allow).has("fixture"), false);
});
