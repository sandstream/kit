import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { it } from "node:test";
import {
  generatedPrePushCommandLines,
  gitHookPathArgument,
  originalKitHookCommand,
  renderHookScript,
} from "./git-hook-script.js";
import { missingHookCommands } from "./hooks.js";
import { kitWrapperPath } from "./kit-wrapper.js";
import { shellSplit } from "./utils/shellSplit.js";

it("uses Git sh path syntax on Windows and preserves POSIX backslashes", () => {
  const windowsPath = "C:\\Team's Home\\.kit\\bin\\kit";
  const posixPath = "/tmp/Team's Home\\data/.kit/bin/kit";
  assert.deepEqual(shellSplit(gitHookPathArgument(windowsPath, "win32")), [
    "C:/Team's Home/.kit/bin/kit",
  ]);
  assert.deepEqual(shellSplit(gitHookPathArgument(posixPath, "darwin")), [posixPath]);
});

it("preserves the installed spelling of a plain Unicode wrapper path", () => {
  const legacy = "/tmp/A\u030Asa/.kit/bin/kit";
  assert.equal(gitHookPathArgument(legacy, "darwin"), legacy);
  const command = `${legacy} context check`;
  assert.equal(
    generatedPrePushCommandLines(renderHookScript("pre-push", [command], true))[0].command,
    command,
  );
});

it("locates the actual quoted wrapper line and rejects an edited generated template", () => {
  const childEnv = process.platform === "win32" ? "USERPROFILE" : "HOME";
  const prior = process.env[childEnv];
  const home = join(process.cwd(), "team's shared home");
  process.env[childEnv] = home;
  try {
    const bare = "kit context check --require-declaration";
    const wrapper = kitWrapperPath();
    const actual = `${gitHookPathArgument(wrapper)} context check --require-declaration`;
    const body = renderHookScript("pre-push", [actual]);
    const [step] = generatedPrePushCommandLines(body.replace(/\n/g, "\r\n"));
    assert.equal(step.command, actual);
    assert.equal(body.split("\n")[step.line - 1], `if ${actual}; then`);
    assert.equal(originalKitHookCommand(step.command), bare);
    assert.deepEqual(missingHookCommands(body, [bare]), []);
    assert.deepEqual(missingHookCommands(`#!/bin/sh\n# ${actual}\nexit 0\n`, [bare]), [bare]);
    assert.deepEqual(generatedPrePushCommandLines(body.replace("set -e", "set +e")), []);
    assert.deepEqual(missingHookCommands(renderHookScript("pre-push", [bare]), [bare]), []);
    const broken = renderHookScript(
      "pre-push",
      [`${wrapper} context check --require-declaration`],
      true,
    );
    assert.deepEqual(missingHookCommands(broken, [bare]), [bare]);
  } finally {
    if (prior === undefined) delete process.env[childEnv];
    else process.env[childEnv] = prior;
  }
});

it("prints a literal command label while the command itself still expands its quoted argument", (t) => {
  if (process.platform === "win32") return t.skip("uses the POSIX sh hook runner");
  const command = 'printf "%s" "$KIT_TEST_HOOK_VALUE"';
  const run = spawnSync("/bin/sh", [], {
    input: renderHookScript("pre-commit", [command]),
    env: { ...process.env, KIT_TEST_HOOK_VALUE: "test-value" },
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  assert.ok(run.stdout.includes(command));
  assert.equal(run.stdout.split("test-value").length - 1, 1);
});
