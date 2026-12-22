import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseInstallCommand } from "./install-gate.js";
import { replacePackageFlags } from "./install-gate-runner-flags.js";

// A runner reads -p/--package/--spec/--from only before the command it runs. The same flag after
// that command is the command's own argument: `pnpm dlx eas-cli submit -p ios` fetches eas-cli,
// not a package called `ios` (kit-research efh-masters-anchor-vs-kit).
describe("runner package flags stop at the command the runner runs", () => {
  for (const runner of ["pnpm dlx", "yarn dlx", "bunx", "bun x", "npx", "npm exec"]) {
    it(`${runner} some-cli run -p other-word gates some-cli`, () => {
      const refs = parseInstallCommand(`${runner} some-cli run -p other-word`).refs;
      assert.deepEqual(refs, ["npm:some-cli"]);
    });
  }

  it("pnpm dlx eas-cli submit -p ios gates eas-cli, not ios", () => {
    assert.deepEqual(parseInstallCommand("pnpm dlx eas-cli submit -p ios").refs, ["npm:eas-cli"]);
  });

  for (const cmd of [
    "uvx some-cli run --from other-word",
    "uv tool run some-cli run --from other-word",
    "pipx run some-cli run --spec other-word",
    "uvx some-cli run -p other-word",
  ]) {
    it(`${cmd} gates some-cli`, () => {
      assert.deepEqual(parseInstallCommand(cmd).refs, ["pip:some-cli"]);
    });
  }

  for (const cmd of [
    "npx -p some-cli some-bin",
    "bunx --package some-cli some-bin",
    "bunx -p some-cli some-bin run -p other-word",
    "pnpm --package=some-cli dlx some-bin",
    "yarn dlx -p some-cli some-bin",
    "npm exec --package=some-cli -- some-bin",
  ]) {
    it(`${cmd} still gates the flagged package`, () => {
      assert.deepEqual(parseInstallCommand(cmd).refs, ["npm:some-cli"]);
    });
  }

  for (const cmd of ["uvx --from some-cli some-bin", "pipx run --spec some-cli some-bin"]) {
    it(`${cmd} still gates the flagged package`, () => {
      assert.deepEqual(parseInstallCommand(cmd).refs, ["pip:some-cli"]);
    });
  }

  it("scans every token when no stop is given, and from the stop only past flags", () => {
    const tokens = ["pnpm", "dlx", "some-cli", "run", "-p", "other-word"];
    assert.deepEqual(replacePackageFlags(tokens), ["other-word"]);
    assert.deepEqual(replacePackageFlags(tokens, 2), []);
    assert.deepEqual(replacePackageFlags(["yarn", "dlx", "-p", "a", "b", "-p", "c"], 3), ["a"]);
  });
});
