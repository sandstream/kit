import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { clusterHas, isLong, options, positionals } from "./install-gate-args.js";

describe("install gate args", () => {
  it("splits options and positionals at --", () => {
    assert.deepEqual(options(["-f", "a", "--", "-b"]), ["-f", "a"]);
    assert.deepEqual(positionals(["-f", "a", "--", "-b"]), ["a", "-b"]);
    assert.deepEqual(positionals(["-f", "a"]), ["a"]);
  });

  it("accepts a long option prefix git accepts, with or without a value", () => {
    assert.equal(isLong("--forc", "--force", 3), true);
    assert.equal(isLong("--force=x", "--force", 3), true);
    assert.equal(isLong("--f", "--force", 4), false);
    assert.equal(isLong("--fork", "--force", 3), false);
  });

  it("reads a short-option cluster up to the first letter that takes a value", () => {
    assert.equal(clusterHas("-fdx", "f"), true);
    assert.equal(clusterHas("-bf", "f", "b"), false);
    assert.equal(clusterHas("--force", "f"), false);
  });
});
