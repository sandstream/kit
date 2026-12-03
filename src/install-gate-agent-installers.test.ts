/**
 * Gemini CLI (`gemini extensions install`, `gemini skills install`) and Antigravity (`agy plugin
 * install`) fetch code that runs inside the agent, as `claude plugin marketplace add` does. kit wires
 * its gate into both agents, yet these installers passed it with exit 0 (kit-research
 * relai-agent-eval-loop-vs-kit, E2). They are triaged like the Claude Code and Codex marketplaces.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate, parseInstallCommand } from "./install-gate.js";

const probe = (command: string) => {
  const p = parseInstallCommand(command);
  return {
    isInstall: p.isInstall,
    repos: p.refs.filter((ref) => ref.startsWith("github:")),
    unverifiable: p.unverifiable,
  };
};

const TRIAGED = { isInstall: true, repos: ["github:owner/repo"], unverifiable: [] };

const INSTALLERS = [
  ["gemini extensions install", "gemini-extension"],
  ["gemini skills install", "gemini-skill"],
  ["agy plugin install", "antigravity-plugin"],
] as const;

describe("install gate: Gemini CLI and Antigravity installers are triaged", () => {
  it("triages a GitHub source in the vendors' documented forms and common spellings", () => {
    for (const command of [
      "gemini extensions install https://github.com/owner/repo",
      "gemini extensions install https://github.com/owner/repo --ref v1.2.0 --consent",
      "gemini extensions install --ref=main --auto-update https://github.com/owner/repo.git",
      "gemini skills install https://github.com/owner/repo.git --path skills",
      "gemini skills install --scope workspace --path skills/x https://github.com/owner/repo.git",
      "gemini skills install https://github.com/owner/repo.git --consent",
      "npx -y @google/gemini-cli extensions install https://github.com/owner/repo",
      "agy plugin install https://github.com/owner/repo",
      "agy plugin install https://github.com/owner/repo.git",
      "/usr/local/bin/agy plugin install https://github.com/owner/repo",
      "sh -c 'gemini extensions install https://github.com/owner/repo'",
    ]) {
      assert.deepEqual(probe(command), TRIAGED, command);
    }
  });

  it("refuses a source it cannot triage, and an install with no source", () => {
    for (const [installer, label] of INSTALLERS) {
      for (const source of ["https://gitlab.com/owner/repo", "https://example.com/x.git"]) {
        const p = probe(`${installer} ${source}`);
        assert.equal(p.isInstall, true, `${installer} ${source}`);
        assert.deepEqual(p.unverifiable, [`${label}:${source}`], `${installer} ${source}`);
      }
      assert.deepEqual(probe(installer).unverifiable, [`${label}:<none>`], installer);
    }
  });

  it("passes a local path and Antigravity's own marketplace names", () => {
    for (const command of [
      "gemini extensions install ./my-extension",
      "gemini skills install ../skills/mine --scope workspace",
      "agy plugin install /path/to/local/plugin",
      "agy plugin install firebase",
      "agy plugin install firebase@antigravity-plugins-official",
      "gemini extensions list",
      "gemini extensions update --all",
      "gemini extensions link ./dev-extension",
      "agy plugin list --json",
      "agy plugin uninstall firebase",
    ]) {
      const p = probe(command);
      assert.deepEqual(p.repos, [], command);
      assert.deepEqual(p.unverifiable, [], command);
    }
  });

  it("blocks the install when repo triage fails", async () => {
    for (const [installer] of INSTALLERS) {
      const checked: string[] = [];
      const verdict = await decideBashGate(`${installer} https://github.com/owner/repo`, {
        runTriage: async (type, target) => {
          checked.push(`${type}:${target}`);
          return { type, target, passed: false, output: "TRIAGE FAILED" };
        },
      });
      assert.equal(verdict.block, true, installer);
      assert.deepEqual(checked, ["repo:https://github.com/owner/repo"], installer);
    }
  });
});

describe("install gate: Windows local paths for agent installers", () => {
  it("passes a Windows local path and still refuses a host:path source", () => {
    // kit ships to Windows: a drive or UNC path is the user's own code, not a remote source.
    for (const [installer, label] of INSTALLERS) {
      for (const path of [
        "'C:\\plugins\\x'",
        "C:/plugins/x",
        "'d:\\x'",
        "'\\\\server\\share\\x'",
        "'.\\x'",
        "'..\\x'",
      ]) {
        const p = probe(`${installer} ${path}`);
        assert.deepEqual(p.repos, [], `${installer} ${path}`);
        assert.deepEqual(p.unverifiable, [], `${installer} ${path}`);
      }
      for (const source of ["git@gitlab.com:owner/repo.git", "c:owner/repo", "file://C:/x"]) {
        const p = probe(`${installer} ${source}`);
        assert.equal(p.unverifiable.length, 1, `${installer} ${source}`);
        assert.ok(p.unverifiable[0].startsWith(`${label}:`), p.unverifiable[0]);
        assert.ok(p.unverifiable[0].endsWith(source.slice(-10)), p.unverifiable[0]);
      }
    }
  });
});
