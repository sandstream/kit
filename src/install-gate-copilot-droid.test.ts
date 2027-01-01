/**
 * GitHub Copilot CLI and Factory Droid plugin installs reach triage, as the same marketplace does
 * for Claude Code and Codex. Command forms are the vendors' documented ones, read 2027-01-01.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate, parseInstallCommand } from "./install-gate.js";

const SHA = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b";
const probe = (command: string) => {
  const p = parseInstallCommand(command);
  return { isInstall: p.isInstall, refs: p.refs, unverifiable: p.unverifiable };
};

describe("install gate: Copilot CLI and Droid plugins", () => {
  it("triages a GitHub source in every documented form", () => {
    for (const command of [
      "copilot plugin marketplace add owner/repo",
      "copilot plugins marketplaces add owner/repo#v1",
      "copilot plugin marketplace add https://github.com/owner/repo",
      "copilot plugin install owner/repo",
      "copilot plugin add owner/repo:path/to/plugin",
      "copilot plugin install https://github.com/owner/repo.git",
      "copilot plugin install --config-dir x owner/repo",
      "npx -y @github/copilot plugin install owner/repo",
      "droid plugin marketplace add owner/repo",
      "droid plugin marketplace add 'owner/repo#v1.2.0'",
      `droid plugin marketplace add https://github.com/owner/repo@${SHA}`,
      "sh -c 'droid plugin marketplace add https://github.com/owner/repo'",
    ]) {
      const p = probe(command);
      assert.equal(p.isInstall, true, command);
      assert.ok(p.refs.includes("github:owner/repo"), command);
      assert.deepEqual(p.unverifiable, [], command);
    }
  });

  it("refuses a source it cannot triage, and an add with no source", () => {
    for (const agent of ["copilot", "droid"]) {
      for (const source of ["https://gitlab.com/owner/repo", "https://example.com/x.git"]) {
        const p = probe(`${agent} plugin marketplace add ${source}`);
        assert.deepEqual(p.unverifiable, [`${agent}-plugin:${source}`]);
      }
      const none = probe(`${agent} plugin marketplace add`);
      assert.deepEqual(none.unverifiable, [`${agent}-plugin:<none>`]);
    }
  });

  it("passes local folders, earlier marketplaces and commands that add nothing", () => {
    for (const command of [
      "copilot plugin install ./my-plugin",
      "copilot plugin install name@awesome-copilot",
      "copilot plugin update --all",
      "copilot plugin marketplace list --json",
      "copilot -p hello",
      "droid plugin marketplace add ./local",
      "droid plugin install @scope/name@market --scope user",
      "droid plugin uninstall name@market --scope project",
    ]) {
      const p = probe(command);
      assert.deepEqual(p.refs, [], command);
      assert.deepEqual(p.unverifiable, [], command);
    }
  });

  it("blocks the install when triage of the repository fails", async () => {
    for (const agent of ["copilot", "droid"]) {
      const verdict = await decideBashGate(`${agent} plugin marketplace add owner/repo`, {
        runTriage: async (type, target) => ({ type, target, passed: false, output: "FAILED" }),
      });
      assert.equal(verdict.block, true, agent);
    }
  });
});
