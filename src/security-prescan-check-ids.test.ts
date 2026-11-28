import assert from "node:assert/strict";
import { it } from "node:test";
import {
  builtinCheckForCategory,
  isPrescanBuiltinCheckId,
  PRESCAN_BUILTIN_CHECK_IDS,
} from "./security-prescan-check-ids.js";

it("attributes only the categories with defined local coverage", () => {
  for (const check of PRESCAN_BUILTIN_CHECK_IDS) {
    assert.equal(isPrescanBuiltinCheckId(check), true);
    assert.equal(builtinCheckForCategory(check), check);
  }
  assert.equal(isPrescanBuiltinCheckId("gitignore-missing"), false);
  assert.equal(builtinCheckForCategory("gitignore-missing"), "gitignore-holes");
  assert.equal(builtinCheckForCategory("repo-public"), undefined);
  assert.equal(builtinCheckForCategory("secret-leak"), undefined);
  assert.equal(isPrescanBuiltinCheckId(null), false);
});
