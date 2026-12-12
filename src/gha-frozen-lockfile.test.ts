import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { auditFrozenLockfile } from "./gha-frozen-lockfile.js";
import { auditWorkflow } from "./gha-audit.js";

const wf = (...runs: string[]) =>
  [
    "name: ci",
    "on: pull_request",
    "permissions:",
    "  contents: read",
    "jobs:",
    "  test:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
    "      - run: |",
    ...runs.map((r) => `          ${r}`),
  ].join("\n");

// kit-research pnpm-ghsa-jg5c-8mvg-5wph-gvs-escape-vs-kit: non-frozen `pnpm install` in CI runs
// the fresh resolution path that skips store-containment validation.
describe("auditFrozenLockfile", () => {
  for (const cmd of [
    "pnpm install",
    "pnpm i --prefer-offline",
    "pnpm install --frozen-lockfile=false",
    "yarn install",
    "bun install",
    "bun i",
    "npm install",
    "npm i --ignore-scripts",
    "cd web && pnpm install",
  ]) {
    it(`warns on non-frozen CI install: ${cmd}`, () => {
      const rows = auditFrozenLockfile(wf(cmd), "ci.yml");
      assert.equal(rows.length, 1, cmd);
      assert.equal(rows[0]!.status, "warn");
      assert.equal(rows[0]!.severity, "medium");
      assert.match(rows[0]!.name, /non-frozen CI install/);
    });
  }

  for (const cmd of [
    "npm ci",
    "npm ci --ignore-scripts",
    "pnpm install --frozen-lockfile",
    "pnpm i --frozen-lockfile --ignore-scripts",
    "pnpm install --offline",
    "yarn install --frozen-lockfile",
    "yarn install --immutable",
    "bun install --frozen-lockfile",
    "npm install --package-lock-only",
    "npm install --dry-run",
    // Named package installs are handled by gha-unpinned-install, not double-reported here.
    "npm install -g typescript@5.4.5",
    "pnpm install lodash@4.17.21",
  ]) {
    it(`allows frozen or named install: ${cmd}`, () => {
      assert.deepEqual(auditFrozenLockfile(wf(cmd), "ci.yml"), [], cmd);
    });
  }

  it("wires into auditWorkflow so kit gha-audit flags bare pnpm install", () => {
    const rows = auditWorkflow(wf("pnpm install"), "ci.yml");
    assert.ok(
      rows.some((r) => r.name === "non-frozen CI install (ci.yml)"),
      JSON.stringify(rows.map((r) => r.name)),
    );
  });
});
