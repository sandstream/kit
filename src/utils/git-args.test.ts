import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { safeGitArgs, safeGitRefArgs } from "./git-args.js";

describe("safeGitArgs and safeGitRefArgs", () => {
  it("prepends fsmonitor, signature, gpg, quotepath, and ext/fd protocol hardening flags", () => {
    const argv = safeGitArgs(["status", "--porcelain"]);
    assert.ok(argv.includes("core.fsmonitor=false"));
    assert.ok(argv.includes("core.quotepath=off"));
    assert.ok(argv.includes("log.showSignature=false"));
    assert.ok(argv.includes("gpg.program=false"));
    assert.ok(argv.includes("protocol.ext.allow=never"));
    assert.ok(argv.includes("protocol.fd.allow=never"));
    assert.deepEqual(argv.slice(-2), ["status", "--porcelain"]);
  });

  it("supports --no-pager and -C <cwd> options before config overrides", () => {
    const argv = safeGitArgs(["log", "-n", "5"], { cwd: "/tmp/repo", noPager: true });
    assert.equal(argv[0], "--no-pager");
    assert.equal(argv[1], "-C");
    assert.equal(argv[2], "/tmp/repo");
    assert.ok(argv.indexOf("core.fsmonitor=false") > 2);
    assert.deepEqual(argv.slice(-3), ["log", "-n", "5"]);
  });

  it("inserts --end-of-options before untrusted ref operands in safeGitRefArgs", () => {
    const argv = safeGitRefArgs(["rev-parse", "--verify"], ["--upload-pack=evil"], {
      cwd: "/tmp/repo",
    });
    const endIdx = argv.indexOf("--end-of-options");
    assert.ok(endIdx > 0, "must include --end-of-options");
    assert.equal(argv[endIdx - 1], "--verify");
    assert.equal(argv[endIdx + 1], "--upload-pack=evil");
    assert.ok(argv.includes("core.fsmonitor=false"));
  });
});
