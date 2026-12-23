import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { kitArguments, runsNoKit } from "./install-gate-kit-run.js";

const argv = (command: string) => command.split(" ");

describe("kitArguments: the words kit reads, however it is started", () => {
  for (const start of [
    "kit",
    "~/.kit/bin/kit",
    "C:\\tools\\kit.cmd",
    "sandstream-kit",
    "npx sandstream-kit",
    "npx -y sandstream-kit@8",
    "npx -p sandstream-kit kit",
    "npm exec -- sandstream-kit",
    "pnpm dlx sandstream-kit",
    "node dist/cli.js",
    "node --no-warnings ../kit/dist/cli.js",
    "node /opt/node_modules/sandstream-kit/dist/cli.js",
  ])
    it(start, () => assert.deepEqual(kitArguments(argv(`${start} env list`)), ["env", "list"]));

  for (const other of ["git env list", "node server.js env list", "npx vitest env list", ""])
    it(`not kit: ${other || "(nothing)"}`, () => assert.equal(kitArguments(argv(other)), null));
});

describe("runsNoKit: one program kit can read, and not kit", () => {
  for (const command of [
    "node --test dist/a.test.js",
    "node --import ./hook.mjs --test a.test.js",
    "node scripts/prepush.mjs --allow x",
    "X=1 node a.js",
    "env X=1 node a.js",
    "timeout 60 env X=1 node --test a.test.js",
    "tsx scripts/a.ts",
    "python3 -m pytest -q",
    "python3 tools/a.py",
    "pytest -q",
    "tsc -p .",
  ])
    it(`yes: ${command}`, () => assert.equal(runsNoKit(argv(command)), true));

  for (const command of [
    "kit check",
    "node dist/cli.js check",
    "node ~/.kit/bin/kit check",
    "node",
    "node -",
    "node -e code",
    "node -pe code",
    "node --eval=code",
    "node $CLI",
    "python3 -c code",
    "python3 -m tool",
    "bash a.sh",
    "sh -c code",
    "./a.sh",
    "npm test",
    "npm run test",
    "npx vitest",
    "make test",
    "git commit",
    "unknown a.js",
    "$CMD a.js",
    "X=1",
    "env X=1",
  ])
    it(`no: ${command}`, () => assert.equal(runsNoKit(argv(command)), false));
});
