/**
 * An npx bin warning on a passing install is about a bin the command does not run (kit-research
 * unhobbling batch, 2026-12-12): `npx -p cowsay cowsay hi` printed "npx cowthink: without a local
 * install npx fetches ...". The command names the package, so npx runs that package's own bin. The
 * gate keeps the warning for an install (`npm install cowsay`), where a later bare `npx cowthink`
 * is still possible.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseInstallCommand } from "./install-gate.js";
import { passWarningLines } from "./triage-warnings.js";

const NPX_BIN =
  "npx cowthink: without a local install npx fetches the npm name 'cowthink', which nobody has registered and anyone can claim -- install cowsay first, or run npx -p cowsay cowthink";
const verdict = (tool: string) => ({
  tool,
  decision: "pass" as const,
  warnings: [NPX_BIN, "single maintainer -- bus-factor / takeover risk"],
});

describe("runner packages: what an npx or npm exec segment runs", () => {
  it("names the package of npx -p, npx <pkg> and npm exec", () => {
    assert.deepEqual(parseInstallCommand("npx -p cowsay cowsay hi").runnerPackages, ["cowsay"]);
    assert.deepEqual(parseInstallCommand("npx @metaharness/redblue init").runnerPackages, [
      "@metaharness/redblue",
    ]);
    assert.deepEqual(
      parseInstallCommand("npm exec --package=cowsay@1.6.0 -- cowsay hi").runnerPackages,
      ["cowsay"],
    );
  });

  it("names nothing for an install or a plain command", () => {
    assert.deepEqual(parseInstallCommand("npm install cowsay").runnerPackages, []);
    assert.deepEqual(parseInstallCommand("ls -la").runnerPackages, []);
  });
});

describe("pass warnings: npx bin warnings of a package the command runs", () => {
  it("drops the npx bin warning, keeps the others", () => {
    const lines = passWarningLines("g", [verdict("npm:cowsay")], false, new Set(["npm:cowsay"]));
    assert.deepEqual(lines, [
      "g: warning: npm:cowsay: single maintainer -- bus-factor / takeover risk",
    ]);
  });

  it("matches a versioned or scoped tool name", () => {
    const ran = new Set(["npm:cowsay", "npm:@scope/pkg"]);
    for (const tool of ["npm:cowsay@1.6.0", "npm:@scope/pkg@2.0.0", "npm:@scope/pkg"]) {
      const lines = passWarningLines("g", [verdict(tool)], false, ran);
      assert.equal(lines.length, 1, tool);
    }
  });

  it("keeps the npx bin warning for a package the command does not run", () => {
    assert.equal(passWarningLines("g", [verdict("npm:cowsay")], false, new Set()).length, 2);
    assert.equal(
      passWarningLines("g", [verdict("npm:cowsay")], false, new Set(["npm:other"])).length,
      2,
    );
  });
});
