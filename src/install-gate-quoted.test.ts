import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { quotedCommandBodies, runnerManagerBodies } from "./install-gate-quoted.js";

const long = "x".repeat(20_000);

describe("quotedCommandBodies", () => {
  for (const [carrier, body] of [
    ["bash -c '%'", `npm i a #${long}`],
    ["/bin/bash -euo pipefail -lc $'%'", `npm i a #${long}`],
    ["eval '%'", `npm i a #${long}`],
    ["xargs '%'", `npm i a ${long}`],
    ["bash <<< '%'", `npm i a #${long}`],
    ["npm exec -c '%'", `npm i a #${long}`],
    ["corepack pnpm@9 dlx --call='%'", `npm i a #${long}`],
  ] as const)
    it(`reads the whole string: ${carrier}`, () => {
      assert.ok(quotedCommandBodies(carrier.split("%").join(body)).includes(body));
    });

  it("reads a command that stands after long filler in the same string", () => {
    const body = `: ${long}; npm i a`;
    assert.deepEqual(quotedCommandBodies(`bash -c '${body}'`), [body]);
  });

  it("unescapes a double-quoted body and keeps a single-quoted one", () => {
    assert.ok(quotedCommandBodies('sh -c "sh -c \\"npm i x\\""').includes('sh -c "npm i x"'));
    assert.ok(quotedCommandBodies("sh -c 'a \\d'").includes("a \\d"));
  });

  it("reads the whole shell word past a POSIX single-quote escape", () => {
    const word = `echo '\\''${long}'\\''; npm i x`;
    assert.ok(quotedCommandBodies(`bash -c '${word}'`).includes(`echo '${long}'; npm i x`));
  });

  it("reads every carrier in a text, and a string that never closes", () => {
    assert.deepEqual(quotedCommandBodies("sh -c 'a' ; sh -c 'b' ; eval 'c'"), ["a", "b", "c"]);
    assert.deepEqual(quotedCommandBodies("sh -c 'npm i x"), ["npm i x"]);
  });

  it("does not take -c in another command, or --call on another line", () => {
    assert.deepEqual(quotedCommandBodies(`git commit -m "x" -c 'npm i x'`), []);
    assert.deepEqual(quotedCommandBodies("npm exec jest\nfoo -c 'npm i x'"), []);
  });
});

describe("runnerManagerBodies", () => {
  for (const runner of ["npx", "bunx", "npx -y", "pnpm@9 exec", "npm exec -- A=1"])
    it(`reads the rest of the line after ${runner}`, () => {
      const inner = `npm i ./${long} evil`;
      assert.deepEqual(runnerManagerBodies(`${runner} ${inner}\nls`), [inner]);
    });

  it("reads nothing for a runner of another tool", () => {
    assert.deepEqual(runnerManagerBodies("npx eslint npm"), []);
  });
});
