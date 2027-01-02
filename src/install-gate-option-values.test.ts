import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { foldOptionValues } from "./install-gate-flags.js";
import { parseInstallCommand } from "./install-gate.js";

/**
 * An option's separate value AFTER the verb is not a package: `pnpm install --filter web` was
 * refused because `web` read as one. Which options take a value comes from each manager's own
 * source (npm 10.9, pnpm 10.28, yarn 1.22). Where it is not known, the value stays judged.
 */
const probe = (cmd: string) => parseInstallCommand(cmd);

describe("install gate: an option's value after the verb is not a package", () => {
  const bare = [
    "pnpm install --frozen-lockfile --ignore-scripts --filter @example/web...",
    "pnpm install -F web",
    "pnpm install --filter-prod web",
    "pnpm install --reporter silent",
    "pnpm install --filter web --filter api",
    "npm install --workspace web",
    "npm ci -w web",
    "npm install --loglevel error",
    "yarn install --network-timeout 100000",
    "yarn install --cache-folder cc",
  ];
  for (const cmd of bare) {
    it(`reads ${cmd} as a bare install, still checked as one`, () => {
      const p = probe(cmd);
      assert.deepEqual([p.refs, p.unverifiable, p.bareInstall], [[], [], true]);
    });
  }
});

describe("install gate: a package next to an option is still judged", () => {
  const judged: [string, string[]][] = [
    ["pnpm add --filter web evil-x", ["npm:evil-x"]],
    ["pnpm add evil-x --filter web", ["npm:evil-x"]],
    ["pnpm install --filter web evil-x", ["npm:evil-x"]],
    // `web` was judged in place of the package that runs: a hole, not only a needless stop.
    ["pnpm dlx --filter web evil-x", ["npm:evil-x"]],
    ["pnpm dlx tool-x --filter evil-x", ["npm:tool-x"]],
    ["npm install -w web evil-x", ["npm:evil-x"]],
    // These take no value in that manager.
    ["pnpm add -w evil-x", ["npm:evil-x"]],
    ["pnpm add --workspace evil-x", ["npm:evil-x"]],
    ["npm install --workspaces evil-x", ["npm:evil-x"]],
    ["npm install --filter evil-x", ["npm:evil-x"]],
    ["npm install -F evil-x", ["npm:evil-x"]],
    ["yarn add -W evil-x", ["npm:evil-x"]],
    ["yarn add --filter evil-x", ["npm:evil-x"]],
    // An option followed by another option or by `--` does not hide what comes after.
    ["pnpm add --filter -D evil-x", ["npm:evil-x"]],
    ["pnpm add --filter -- evil-x", ["npm:evil-x"]],
    ["pnpm add -- --filter evil-x", ["npm:evil-x"]],
    // Not measured for bun, so both words stay judged.
    ["bun add --filter web evil-x", ["npm:web", "npm:evil-x"]],
  ];
  for (const [cmd, refs] of judged) {
    it(`judges ${cmd}`, () => assert.deepEqual(probe(cmd).refs, refs));
  }

  it("keeps the stop when the command names the manager's version", () => {
    assert.ok(probe("npx npm@6 install --workspace evil-x").refs.includes("npm:evil-x"));
    const tokens = ["npm", "install", "--workspace", "evil-x"];
    foldOptionValues(tokens, "npm@6");
    assert.equal(tokens.length, 4);
  });
});
