import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { decideBashGate } from "./install-gate.js";
import { ghTokenAction } from "./gh-token-actions.js";

const ACCESS = "changes who can access or change the repository";

// kit-research ncsc-se-ai-assisted-attacks-vs-kit measured the first three at exit 0; the rest are
// the other access paths the owner approved (decision-sweep-2026-12-04, item 1.8).
const REFUSED: Array<[string, string]> = [
  [
    "gh repo edit o/r --visibility public --accept-visibility-change-consequences",
    "gh repo edit --visibility",
  ],
  [
    "gh api -X DELETE repos/o/r/branches/main/protection",
    "gh api -X DELETE repos/o/r/branches/main/protection",
  ],
  [
    "gh api -X PUT repos/o/r/collaborators/someone -f permission=admin",
    "gh api -X PUT repos/o/r/collaborators/someone",
  ],
  // the branch protection subresources, and a branch name with a slash
  [
    "gh api --method PUT repos/o/r/branches/main/protection --input p.json",
    "gh api -X PUT repos/o/r/branches/main/protection",
  ],
  [
    "gh api -X DELETE repos/o/r/branches/main/protection/enforce_admins",
    "gh api -X DELETE repos/o/r/branches/main/protection/enforce_admins",
  ],
  [
    "gh api -X DELETE repos/o/r/branches/release/v1/protection",
    "gh api -X DELETE repos/o/r/branches/release/v1/protection",
  ],
  // rulesets, repository and organization
  [
    "gh api repos/o/r/rulesets -f name=x -f enforcement=disabled",
    "gh api -X POST repos/o/r/rulesets",
  ],
  ["gh api -X DELETE repos/o/r/rulesets/42", "gh api -X DELETE repos/o/r/rulesets/42"],
  ["gh api -X PUT orgs/o/rulesets/42 -f enforcement=disabled", "gh api -X PUT orgs/o/rulesets/42"],
  // collaborators, deploy keys, the user's own keys, teams and members
  [
    "gh api -X DELETE repos/o/r/collaborators/someone",
    "gh api -X DELETE repos/o/r/collaborators/someone",
  ],
  [
    "gh api repos/o/r/keys -f title=k -f key=ssh-ed25519 -F read_only=false",
    "gh api -X POST repos/o/r/keys",
  ],
  ["gh api -X DELETE repos/o/r/keys/7", "gh api -X DELETE repos/o/r/keys/7"],
  ["gh api user/keys -f key=ssh-ed25519", "gh api -X POST user/keys"],
  ["gh api -X DELETE /user/keys/7", "gh api -X DELETE user/keys/7"],
  [
    "gh api -X PUT orgs/o/teams/t/repos/o/r -f permission=admin",
    "gh api -X PUT orgs/o/teams/t/repos/o/r",
  ],
  ["gh api -X PUT teams/9/repos/o/r", "gh api -X PUT teams/9/repos/o/r"],
  ["gh api -X DELETE orgs/o/members/someone", "gh api -X DELETE orgs/o/members/someone"],
  [
    "gh api -X PUT orgs/o/memberships/someone -f role=admin",
    "gh api -X PUT orgs/o/memberships/someone",
  ],
  // the REST form of gh repo edit, and its other access flags
  ["gh api -X PATCH repos/o/r -f visibility=public", "gh api -X PATCH repos/o/r"],
  ["gh api -X PATCH repos/o/r -F private=false", "gh api -X PATCH repos/o/r"],
  ["gh api -X PATCH repos/o/r -f default_branch=evil", "gh api -X PATCH repos/o/r"],
  [
    "gh api -X PATCH repos/o/r -f security_and_analysis[secret_scanning][status]=disabled",
    "gh api -X PATCH repos/o/r",
  ],
  ["gh api -X PATCH repos/o/r --input settings.json", "gh api -X PATCH repos/o/r"],
  ["gh repo edit --visibility=private", "gh repo edit --visibility"],
  ["gh repo edit o/r --default-branch evil", "gh repo edit --default-branch"],
  ["gh repo edit --enable-secret-scanning=false", "gh repo edit --enable-secret-scanning"],
  [
    "gh repo edit --enable-secret-scanning-push-protection=false",
    "gh repo edit --enable-secret-scanning-push-protection",
  ],
  ["gh repo edit --enable-advanced-security=false", "gh repo edit --enable-advanced-security"],
  ["gh repo deploy-key add key.pub --allow-write", "gh repo deploy-key add"],
  ["gh repo deploy-key delete 7", "gh repo deploy-key delete"],
  ["gh ssh-key add key.pub", "gh ssh-key add"],
  ["gh ssh-key delete 7 --yes", "gh ssh-key delete"],
  // through a carrier
  [
    "sh -c 'gh api -X DELETE repos/o/r/branches/main/protection'",
    "gh api -X DELETE repos/o/r/branches/main/protection",
  ],
];

// Reads of the same paths, and repository edits that change no access.
const ALLOWED = [
  "gh api repos/o/r/branches/main/protection",
  "gh api -X GET repos/o/r/branches/main/protection",
  "gh api repos/o/r/rulesets",
  "gh api --method GET orgs/o/rulesets/42",
  "gh api repos/o/r/collaborators",
  "gh api repos/o/r/collaborators/someone/permission",
  "gh api repos/o/r/keys",
  "gh api user/keys",
  "gh api orgs/o/teams/t/repos/o/r",
  "gh api orgs/o/members",
  "gh api -X HEAD orgs/o/members/someone",
  "gh api repos/o/r",
  "gh api -X PATCH repos/o/r -f description=docs",
  "gh api -X PATCH repos/o/r/issues/1 -f state=closed",
  "gh repo view o/r",
  "gh repo edit o/r --description 'visibility notes' --add-topic security",
  "gh repo edit --enable-issues=false",
  "gh repo deploy-key list",
  "gh ssh-key list",
  "gh repo clone o/r",
];

describe("GitHub token actions: access changes", () => {
  for (const [command, named] of REFUSED) {
    it(`refuses: ${command}`, () => {
      assert.deepEqual(ghTokenAction(command), { kind: ACCESS, named });
    });
  }
  for (const command of ALLOWED) {
    it(`leaves it alone: ${command}`, () => {
      assert.equal(ghTokenAction(command), null);
    });
  }
  it("refuses in gate-bash before any registry request and asks for the person", async () => {
    const verdict = await decideBashGate("gh api -X DELETE repos/o/r/branches/main/protection");
    assert.equal(verdict.block, true);
    assert.match(verdict.reason, new RegExp(`${ACCESS} \\(gh api -X DELETE`));
    assert.match(verdict.reason, /Hand it to the person/);
    assert.deepEqual(verdict.checked, []);
  });
});

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");

describe("GitHub token actions: access changes through the compiled gate, per harness", () => {
  // Claude Code sends a string; Codex sends the same command, or an argv list.
  const payloads: Array<[string, unknown]> = [
    ["Claude Code", "gh repo edit o/r --visibility public"],
    ["Codex", ["gh", "repo", "edit", "o/r", "--visibility", "public"]],
  ];
  for (const [harness, command] of payloads) {
    it(`${harness}: exit 2 on gh repo edit --visibility, exit 0 on gh repo view`, () => {
      const run = (c: unknown) =>
        spawnSync(process.execPath, [CLI_PATH, "gate-bash"], {
          input: JSON.stringify({ tool_name: "Bash", tool_input: { command: c } }),
          encoding: "utf-8",
          env: { ...process.env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_AUDIT_ANCHOR: "0" },
          timeout: 60_000,
        });
      const refused = run(command);
      assert.equal(refused.status, 2, refused.stderr);
      assert.match(refused.stderr, /changes who can access or change the repository/);
      assert.equal(run("gh repo view o/r").status, 0);
    });
  }
});

describe("gate-bash: removing a repository or a release", () => {
  const REMOVE = "deletes or hands over a repository or release";
  it("refuses each way to do it, and leaves reads and topic branches alone", () => {
    for (const command of [
      "gh repo delete o/r --yes",
      "gh -R o/r repo delete",
      "gh repo archive o/r",
      "gh release delete v1 --cleanup-tag",
      "gh release delete-asset v1 a.zip",
      "gh api -X DELETE repos/o/r",
      "gh api -X DELETE repos/o/r/releases/12",
      "gh api -X DELETE repos/o/r/git/refs/heads/main",
      "gh api repos/o/r/transfer -f new_owner=x",
    ])
      assert.equal(ghTokenAction(command)?.kind, REMOVE, command);
    for (const command of [
      "gh repo view o/r",
      "gh repo clone o/delete",
      "gh release list",
      "gh api repos/o/r",
      "gh api -X DELETE repos/o/r/git/refs/heads/topic",
      "gh api -X DELETE repos/o/r/issues/comments/1",
    ])
      assert.equal(ghTokenAction(command), null, command);
  });
});
