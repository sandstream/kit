import { it } from "node:test";
import assert from "node:assert/strict";

import { COMMAND_BARE_FLAGS, flagsWithoutValuesForCommand } from "./flag-surface-bare.js";
import { COMMAND_FLAGS } from "./flag-surface.js";

it("a command's bare flags are flags it accepts", () => {
  for (const [verb, bare] of Object.entries(COMMAND_BARE_FLAGS)) {
    const accepted = new Set(COMMAND_FLAGS[verb] ?? []);
    for (const flag of bare) assert.ok(accepted.has(flag), `kit ${verb} ${flag} is not accepted`);
  }
});

it("flagsWithoutValuesForCommand returns null for a command with no declaration", () => {
  assert.deepEqual(flagsWithoutValuesForCommand("whoami"), ["--json"]);
  assert.equal(flagsWithoutValuesForCommand("no-such-verb"), null);
});
