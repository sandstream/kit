import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { it, type TestContext } from "node:test";
import { resolveGateProofCommand } from "./gate-proof-command.js";
import { generateKitCmdWrapper, generateKitWrapper } from "./kit-wrapper.js";
import { portableGateCommand } from "./portable-gate.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const WINDOWS = process.platform === "win32";
const INSTALL = "gate-bash";
const ENV = "gate-env";

function fixture(t: TestContext, homePrefix = "kit-gate-proof-") {
  const home = mkdtempSync(join(tmpdir(), homePrefix));
  t.after(() => rmTemp(home));

  const runtime = join(home, "runtime (fixture) with spaces");
  const packageDir = join(home, "kit with spaces", "dist");
  mkdirSync(runtime);
  mkdirSync(packageDir, { recursive: true });
  const nodePath = join(runtime, WINDOWS ? "node.exe" : "node");
  const cliPath = join(packageDir, "cli.js");
  writeFileSync(nodePath, "inert interpreter fixture", { mode: 0o700 });
  writeFileSync(cliPath, "// inert entrypoint\n");

  const wrapper = join(home, ".kit", "bin", WINDOWS ? "kit.cmd" : "kit");
  mkdirSync(join(home, ".kit", "bin"), { recursive: true });
  return {
    home,
    nodePath,
    cliPath,
    wrapper,
    pair: { nodePath: realpathSync(nodePath), cliPath: realpathSync(cliPath) },
  };
}

function quoted(path: string): string {
  return '"' + path + '"';
}

it("recognizes the exact local direct invocation with spaces in both paths", (t) => {
  const { home, nodePath, cliPath, pair } = fixture(t);
  const direct = [quoted(nodePath), quoted(cliPath), INSTALL].join(" ");
  assert.deepEqual(resolveGateProofCommand(direct, INSTALL, home), pair);
  assert.equal(resolveGateProofCommand(direct, ENV, home), undefined);
});

it("uses the physical CLI path for a POSIX symlink", (t) => {
  if (WINDOWS) return t.skip("Native Windows symlinks need privileges.");
  const { home, nodePath, cliPath, pair } = fixture(t);
  const alias = join(home, "alias.js");
  symlinkSync(cliPath, alias);
  const direct = ["'" + nodePath + "'", "'" + alias + "'", ENV].join(" ");
  assert.deepEqual(resolveGateProofCommand(direct, ENV, home), pair);
});

it("rejects extra arguments, shell constructs and nonlocal recipes", (t) => {
  const { home, nodePath, cliPath } = fixture(t);
  const direct = [quoted(nodePath), quoted(cliPath), INSTALL].join(" ");
  const refused = [
    direct + " --format cursor",
    direct + "\n# second line",
    direct + " ;",
    direct + "\0",
    "exec " + direct,
    quoted(nodePath) + quoted(cliPath) + " " + INSTALL,
    [quoted(nodePath), quoted("relative.js"), INSTALL].join(" "),
    ["node", quoted(cliPath), INSTALL].join(" "),
    "kit " + INSTALL,
    portableGateCommand(INSTALL),
  ];
  if (WINDOWS) {
    refused.push([quoted(nodePath.slice(2)), quoted(cliPath), INSTALL].join(" "));
  }
  for (const command of refused) {
    assert.equal(resolveGateProofCommand(command, INSTALL, home), undefined);
  }
});

it("rejects real paths that require shell expansion to be modeled", (t) => {
  const { home, nodePath } = fixture(t);
  const cliPath = join(home, "fixture-$HOME.js");
  writeFileSync(cliPath, "// inert entrypoint\n");
  const command = [quoted(nodePath), quoted(cliPath), INSTALL].join(" ");
  assert.equal(resolveGateProofCommand(command, INSTALL, home), undefined);
});

it("recognizes the complete native wrapper and retains a physical observation witness", (t) => {
  const { home, nodePath, cliPath, wrapper, pair } = fixture(t);
  const generate = WINDOWS ? generateKitCmdWrapper : generateKitWrapper;
  const dirs = [join(home, ".local", "share", "mise", "shims"), join(home, ".npm-global", "bin")];
  const body = generate({
    nodePath,
    cliPath,
    miseShimsDir: dirs[0],
    npmGlobalBin: dirs[1],
  });
  writeFileSync(wrapper, body, { mode: 0o700 });

  const command = quoted(wrapper) + " " + ENV;
  const recipe = resolveGateProofCommand(command, ENV, home);
  assert.ok(recipe?.wrapperWitness);
  assert.deepEqual(recipe, {
    ...pair,
    pathPrefix: dirs.join(delimiter),
    wrapperWitness: recipe.wrapperWitness,
  });
  assert.deepEqual(resolveGateProofCommand(command, ENV, home), recipe);
  if (!WINDOWS) {
    assert.deepEqual(resolveGateProofCommand('"$HOME/.kit/bin/kit" ' + ENV, ENV, home), recipe);
  }

  renameSync(wrapper, wrapper + ".original");
  writeFileSync(wrapper, body, { mode: 0o700 });
  const replacement = resolveGateProofCommand(command, ENV, home);
  assert.ok(replacement);
  assert.notEqual(replacement.wrapperWitness, recipe.wrapperWitness);
});

it("recognizes a complete wrapper that inherits the PATH unchanged", (t) => {
  const { home, nodePath, cliPath, wrapper, pair } = fixture(t);
  const generate = WINDOWS ? generateKitCmdWrapper : generateKitWrapper;
  writeFileSync(wrapper, generate({ nodePath, cliPath }), { mode: 0o700 });
  const recipe = resolveGateProofCommand(quoted(wrapper) + " " + ENV, ENV, home);
  assert.ok(recipe?.wrapperWitness);
  assert.deepEqual(recipe, { ...pair, wrapperWitness: recipe.wrapperWitness });
});

it("recognizes an apostrophe in a literal home wrapper and its trusted PATH", (t) => {
  const { home, nodePath, cliPath, wrapper, pair } = fixture(t, "kit team's home-");
  const generate = WINDOWS ? generateKitCmdWrapper : generateKitWrapper;
  const npmGlobalBin = join(home, ".npm-global", "bin");
  writeFileSync(wrapper, generate({ nodePath, cliPath, npmGlobalBin }), { mode: 0o700 });
  const command = WINDOWS ? quoted(wrapper) : '"$HOME/.kit/bin/kit"';
  const recipe = resolveGateProofCommand(command + " " + ENV, ENV, home);
  assert.ok(recipe?.wrapperWitness);
  assert.deepEqual(recipe, {
    ...pair,
    pathPrefix: npmGlobalBin,
    wrapperWitness: recipe.wrapperWitness,
  });
});

it("refuses altered, relative-prefix, and oversized wrappers", (t) => {
  const { home, nodePath, cliPath, wrapper } = fixture(t);
  const generate = WINDOWS ? generateKitCmdWrapper : generateKitWrapper;
  const original = generate({ nodePath, cliPath });
  const unsafe = generate({ nodePath, cliPath, miseShimsDir: "relative-tools" });
  const changed = original.replace(WINDOWS ? "@echo off" : "#!/bin/sh", "fixture");
  const untrusted = generate({
    nodePath,
    cliPath,
    miseShimsDir: join(home, "fixture-tool-directory"),
  });
  const altered = [changed, unsafe, untrusted, Buffer.alloc(64 * 1024 + 1)];
  for (const body of altered) {
    writeFileSync(wrapper, body, { mode: 0o700 });
    assert.equal(resolveGateProofCommand(quoted(wrapper) + " " + ENV, ENV, home), undefined);
  }
});
