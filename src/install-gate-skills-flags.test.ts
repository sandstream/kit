/**
 * The Skills CLI's `--skill`/`-s`, `--agent`/`-a` and `--subagent` take skill and agent names, not
 * repositories. `npx skills add owner/repo --skill '*'` was refused as "unsupported repository
 * source: *" while `owner/repo` itself was the source (kit-research relai-agent-eval-loop-vs-kit,
 * E1). The repository is triaged; a source the gate cannot read is still refused.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseInstallCommand } from "./install-gate.js";

const probe = (command: string) => {
  const p = parseInstallCommand(command);
  return {
    repos: p.refs.filter((ref) => ref.startsWith("github:")),
    unverifiable: p.unverifiable,
  };
};

const TRIAGED = { repos: ["github:owner/repo"], unverifiable: [] };

describe("install gate: Skills CLI name flags are not repository sources", () => {
  it("triages the repository when --skill names every skill", () => {
    for (const command of [
      "npx skills add owner/repo --skill '*'",
      "npx skills add owner/repo -s '*'",
      "npx skills add --skill '*' -- owner/repo",
      "npx skills add owner/repo --skill='*'",
      "npx skills add owner/repo -s'*'",
      "npx skills add owner/repo -gys '*'",
      "npx skills add owner/repo --skill 'eval*' 'start?' --agent claude-code codex -y",
      "npx skills add owner/repo -a '*' --subagent '*'",
      "npx skills add owner/repo --rename x --metadata '{}'",
      "npm exec --package=skills -- skills add owner/repo --skill '*'",
    ]) {
      assert.deepEqual(probe(command), TRIAGED, command);
    }
  });

  it("still reads a source written after a name list", () => {
    // skills 1.10 reads both as skill names; an older parser may read the second as the source.
    assert.deepEqual(probe("npx skills add --skill a owner/repo"), TRIAGED);
    assert.deepEqual(probe("npx skills add -s '*' https://github.com/owner/repo"), TRIAGED);
  });

  it("keeps refusing a source it cannot triage", () => {
    for (const [command, refused] of [
      [
        "npx skills add https://foreign.example/o/r --skill '*'",
        "repo-source:https://foreign.example/o/r",
      ],
      ["npx skills add owner/$REPO --skill '*'", "repo-source:owner/$REPO"],
      [
        "npx skills add --skill a 'https://foreign.example/o/r'",
        "repo-source:https://foreign.example/o/r",
      ],
      ["npx skills add --skill a '$(src)'", "repo-source:$(src)"],
    ]) {
      assert.ok(
        probe(command).unverifiable.includes(refused),
        `${command}: ${probe(command).unverifiable}`,
      );
    }
  });

  it("passes a Windows local path and still refuses a host:path source", () => {
    // kit ships to Windows: a drive or UNC path is the user's own code, as `./pack` is.
    for (const command of [
      "npx skills add 'C:\\skills\\pack' --skill '*'",
      "npx skills add C:/skills/pack -s '*'",
      "npx skills add '\\\\server\\share\\pack'",
      "npx skills add owner/repo --skill a 'D:\\pack'",
    ]) {
      const p = probe(command);
      assert.deepEqual(p.unverifiable, [], command);
      assert.ok(
        p.repos.every((r) => r === "github:owner/repo"),
        command,
      );
    }
    for (const source of ["git@gitlab.com:owner/repo.git", "c:owner/repo"]) {
      assert.equal(probe(`npx skills add ${source} --skill '*'`).unverifiable.length, 1, source);
    }
  });

  it("does not read the value of a name flag as a source", () => {
    // `--skill` takes a value in every Skills CLI version; a host-like name there is not fetched.
    assert.deepEqual(probe("npx skills add owner/repo --skill 'a/b'"), TRIAGED);
    assert.deepEqual(probe("npx skills add owner/repo --agent=x/y"), TRIAGED);
  });
});
