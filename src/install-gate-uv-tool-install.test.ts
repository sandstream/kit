import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseInstallCommand } from "./install-gate.js";

/**
 * `uv tool install` fetches the way `uvx` does: `--from` names the package that provides the
 * tool, and `--with` installs more packages beside it. Before this, the gate read only the
 * positional: `--from git+https://…` passed as a triaged registry name while the code came
 * from git, and the `--with` and `--from` packages were never triaged
 * (kit-research `aip-procedures-vs-kit`).
 */
const probe = (cmd: string) => {
  const p = parseInstallCommand(cmd);
  return { refs: [...p.refs].sort(), unverifiable: p.unverifiable };
};

describe("install gate — uv tool install --from and --with", () => {
  it("triages the --with package beside the tool", () => {
    assert.deepEqual(probe("uv tool install --with evil-y evil-x").refs, [
      "pip:evil-x",
      "pip:evil-y",
    ]);
    assert.deepEqual(probe("uv tool install --with=evil-y evil-x").refs, [
      "pip:evil-x",
      "pip:evil-y",
    ]);
  });

  it("triages the --from package, which is what gets installed", () => {
    assert.deepEqual(probe("uv tool install --from evil-y evil-x").refs, ["pip:evil-y"]);
    assert.deepEqual(probe("uv tool install --from=evil-y evil-x").refs, ["pip:evil-y"]);
  });

  it("blocks a --from source that is not a registry name", () => {
    const p = probe("uv tool install --from git+https://github.com/a/b evil-x");
    assert.deepEqual(p.refs, []);
    assert.deepEqual(p.unverifiable, ["git+https://github.com/a/b"]);
  });

  it("finds the verb behind a uv global option", () => {
    assert.deepEqual(probe("uv --directory /tmp/x tool install --with evil-y evil-x").refs, [
      "pip:evil-x",
      "pip:evil-y",
    ]);
  });

  it("keeps the plain forms", () => {
    assert.deepEqual(probe("uv tool install evil-x").refs, ["pip:evil-x"]);
    assert.deepEqual(probe("uv tool install --force evil-x==1.0.0").refs, ["pip:evil-x==1.0.0"]);
    assert.deepEqual(probe("uv pip install evil-x evil-y").refs, ["pip:evil-x", "pip:evil-y"]);
  });
});
