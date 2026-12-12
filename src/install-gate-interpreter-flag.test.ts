import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseInstallCommand } from "./install-gate.js";

/**
 * uv's `--python` / `-p` and pipx's `--python` name an interpreter, not a package. Before this,
 * the separate value was read as the package: `uv tool install --python 3.14 x` triaged
 * `pip:3.14` and blocked with "package '3.14' not found", and a range such as `">=3.14"` was
 * unverifiable. The real package was never triaged (kit-research `aip-procedures-vs-kit`).
 */
const probe = (cmd: string) => {
  const p = parseInstallCommand(cmd);
  return { refs: p.refs, unverifiable: p.unverifiable };
};

describe("install gate — an interpreter option's value is not a package", () => {
  const forms: [string, string][] = [
    ["uv tool install --python 3.14 evil-x", "pip:evil-x"],
    ["uv tool install -p 3.14 evil-x", "pip:evil-x"],
    ['uv tool install --force --python ">=3.14" "evil-x[server]==0.9.0"', "pip:evil-x==0.9.0"],
    ["uv add --python 3.12 evil-x", "pip:evil-x"],
    ["uv pip install --python 3.12 evil-x", "pip:evil-x"],
    ["uv pip install --python-version 3.12 evil-x", "pip:evil-x"],
    ["pipx install --python python3.12 evil-x", "pip:evil-x"],
    ["uvx -p 3.12 evil-x", "pip:evil-x"],
    ["uvx -p=3.12 evil-x", "pip:evil-x"],
    ["uv tool run -p 3.12 evil-x", "pip:evil-x"],
  ];
  for (const [cmd, ref] of forms) {
    it(`triages only the package in ${cmd}`, () =>
      assert.deepEqual(probe(cmd), { refs: [ref], unverifiable: [] }));
  }

  it("keeps the forms that already worked", () => {
    assert.deepEqual(probe("uv tool install --python=3.14 evil-x").refs, ["pip:evil-x"]);
    assert.deepEqual(probe("uvx --python 3.12 evil-x").refs, ["pip:evil-x"]);
  });

  it("does not skip a value after -p outside uv (npm -p is --package)", () => {
    assert.ok(probe("npx -p evil-x some-bin").refs.includes("npm:evil-x"));
    assert.ok(probe("npx -p=evil-x some-bin").refs.includes("npm:evil-x"));
    assert.deepEqual(probe("uvx --from evil-y evil-x").refs, ["pip:evil-y"]);
  });
});
