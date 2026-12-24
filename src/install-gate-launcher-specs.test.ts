import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { LAUNCHER_NAMES, launcherSpecs } from "./install-gate-launcher-specs.js";

const LISTS = ["flags", "values", "pairs", "text", "rest"] as const;

describe("install-gate-launcher-specs", () => {
  it("places each option once, so its reading does not depend on the order", () => {
    for (const name of LAUNCHER_NAMES)
      for (const spec of launcherSpecs(name)) {
        const options = LISTS.flatMap((list) => spec[list]?.split(" ") ?? []);
        const twice = options.filter((option, i) => options.indexOf(option) !== i);
        assert.deepEqual(twice, [], name);
        assert.ok(!options.includes(""), `${name}: an empty option name`);
      }
  });

  it("knows no launcher by the name of a property", () => {
    assert.deepEqual(launcherSpecs("constructor"), []);
    assert.deepEqual(launcherSpecs("git"), []);
  });
});
