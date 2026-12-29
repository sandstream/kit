import { it } from "node:test";
import assert from "node:assert/strict";
import { authorLabel, defaultProvenance } from "./share-origin.js";

it("credits a person only when no agent session is running", () => {
  assert.equal(defaultProvenance({}), "operator");
  assert.equal(defaultProvenance({ CLAUDECODE: "1" }), "derived");
  assert.equal(defaultProvenance({ CODEX_THREAD_ID: "t1" }), "derived");
});

it("says next to the name when no person stated the entry", () => {
  assert.equal(authorLabel({ author: "Ada" }), "Ada");
  assert.equal(authorLabel({ author: "Ada", provenance: "operator" }), "Ada");
  assert.equal(
    authorLabel({ author: "Ada", provenance: "derived" }),
    "Ada (not stated by a person)",
  );
  assert.equal(
    authorLabel({ author: "Ada", provenance: "inferred" }),
    "Ada (not stated by a person)",
  );
});
