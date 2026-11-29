import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseCiNpmCommand } from "./ci-npm-install-profile.js";

describe("literal npm install commands in CI", () => {
  it("reads only direct npm install arguments from a simple conjunction", () => {
    assert.deepEqual(parseCiNpmCommand("npm ci --ignore-scripts && npm run build"), [
      { command: "ci", flags: { graph: {}, profile: { "ignore-scripts": true } } },
    ]);
    assert.deepEqual(parseCiNpmCommand('echo "npm i" && npm run build'), []);
  });

  it("normalizes aliases, ordered options, and explicit false", () => {
    const example = parseCiNpmCommand(
      "npm i --install-strategy nested --omit optional --ignore-scripts=false --omit='dev' --legacy-peer-deps --omit=dev",
    );
    assert.deepEqual(example, [
      {
        command: "install",
        flags: {
          graph: {
            "legacy-peer-deps": true,
            "install-strategy": "nested",
            omit: ["dev", "optional"],
          },
          profile: { "ignore-scripts": false },
        },
      },
    ]);
    assert.deepEqual(
      example,
      parseCiNpmCommand(
        "npm install --no-ignore-scripts --omit dev --omit=optional --legacy-peer-deps=true --install-strategy=nested",
      ),
    );
    assert.deepEqual(parseCiNpmCommand("npm ci"), [
      { command: "ci", flags: { graph: {}, profile: {} } },
    ]);
  });
});

describe("unmodeled shell and npm arguments", () => {
  for (const command of [
    "npm i -g tiny-fixture",
    "npm install --global",
    "npm install tiny-fixture",
    "npm ci --omit",
    "npm ci --unknown=fixture",
    "npm ci --ignore-scripts --no-ignore-scripts",
    "npm ci --omit=$OMIT_MODE",
    "NPM_CONFIG_IGNORE_SCRIPTS=true npm ci",
    "cd packages/core && npm ci",
    "env npm ci",
    "npm ci &&",
    "npm ci && && npm run build",
    "npm ci || npm install",
    "npm ci | cat",
    "npm ci --ignore-scripts='true",
  ]) {
    it(`refuses ${command}`, () => {
      assert.equal(parseCiNpmCommand(command), null);
    });
  }
});
