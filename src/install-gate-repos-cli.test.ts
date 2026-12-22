/** Compiled gate-bash CLI contracts with only external triage replaced. */
import { it } from "node:test";
import assert from "node:assert/strict";
import { repositoryGateFixture } from "./install-gate-repos-cli.test-support.js";

const gate = repositoryGateFixture();

it("preserves known global option arities through the compiled CLI", () => {
  for (const runner of [
    "npm --loglevel=error exec",
    "npm --loglevel error exec",
    "npm exec --loglevel=error",
    "npx --loglevel error",
    "npm --location=project exec",
    "npm --location project exec",
    "npm -L project exec",
    "npm -C ./project exec",
  ]) {
    const github = gate(`${runner} --package=skills -- skills add owner/repo`);
    assert.equal(github.status, 0, github.stderr);
    assert.match(github.stderr, /FIXTURE_TRIAGE npm:skills/);
    assert.match(github.stderr, /FIXTURE_TRIAGE repo:https:\/\/github\.com\/owner\/repo/);
    const foreign = gate(
      `${runner} --package=skills -- skills add https://foreign.example/owner/repo`,
    );
    assert.equal(foreign.status, 2, foreign.stderr);
    assert.match(foreign.stderr, /unsupported repository source/);
    assert.doesNotMatch(foreign.stderr, /FIXTURE_TRIAGE/);
  }
});

it("masks query credentials before stderr and Cline refusal output", () => {
  for (const source of [
    "https://foreign.example/owner/repo?access_token=fixture-secret",
    "https://github.com/owner/repo?access%5Ftoken=fixture%2Dsecret",
    "https://foreign.example/owner/repo?unlisted_key=fixture-secret",
    "https://foreign.example/owner/repo#fixture-fragment",
    "https://fixture-user:fixture-password@foreign.example/owner/repo?api_key=fixture-secret",
  ]) {
    for (const installer of ["npx skills add", "claude plugin marketplace add"]) {
      for (const format of [undefined, "cline"] as const) {
        const result = gate(`${installer} '${source}'`, format);
        assert.equal(result.status, format ? 0 : 2, result.stderr);
        const output = result.stdout + result.stderr;
        assert.doesNotMatch(output, /fixture/);
        assert.match(output, /(?:foreign\.example|github\.com)\/owner\/repo[?#]\[redacted\]/);
        assert.doesNotMatch(output, /FIXTURE_TRIAGE/);
        if (format) assert.equal(JSON.parse(result.stdout).cancel, true);
      }
    }
  }
});

it("checks executable basenames through the compiled CLI", () => {
  for (const executable of ["./node_modules/.bin/skills", "/opt/tools/skills", "tools/skills"]) {
    const foreign = gate(
      `npm exec --package=skills -- ${executable} add https://foreign.example/owner/repo`,
    );
    assert.equal(foreign.status, 2, foreign.stderr);
    assert.match(foreign.stderr, /unsupported repository source/);
    assert.doesNotMatch(foreign.stderr, /FIXTURE_TRIAGE/);
    const github = gate(`npm exec --package=other -- ${executable} add owner/repo`);
    assert.equal(github.status, 0, github.stderr);
    assert.match(github.stderr, /FIXTURE_TRIAGE npm:other/);
    assert.match(github.stderr, /FIXTURE_TRIAGE repo:https:\/\/github\.com\/owner\/repo/);
    assert.doesNotMatch(github.stderr, /FIXTURE_TRIAGE npm:skills/);
    const local = gate(`npm exec --package=skills -- ${executable} add ./local/repo`);
    assert.equal(local.status, 0, local.stderr);
    assert.doesNotMatch(local.stderr, /FIXTURE_TRIAGE repo:/);
  }
  for (const executable of ["./skills/other", "/opt/skills-helper", "./node_modules/.bin/other"]) {
    const result = gate(
      `npm exec --package=skills -- ${executable} add https://foreign.example/owner/repo`,
    );
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /FIXTURE_TRIAGE npm:skills/);
    assert.doesNotMatch(result.stderr, /FIXTURE_TRIAGE repo:/);
  }
});

it("refuses unresolved npm runner calls through the compiled CLI", () => {
  for (const prefix of [
    "npm exec --package=skills --call",
    "npm exec --package=skills --call=",
    "npm exec --package=skills -c",
    "npx --package=skills --call",
  ]) {
    const result = gate(
      `${prefix}${prefix.endsWith("=") ? "" : " "}'skills add https://foreign.example/owner/repo'`,
    );
    assert.equal(result.status, 2, result.stderr);
    // `npm exec` reads the call text, so it names the source; `npx --call` names the runner.
    assert.match(
      result.stderr,
      /unsupported repository source: https:\/\/foreign\.example|runner-command:/,
    );
    assert.doesNotMatch(result.stderr, /FIXTURE_TRIAGE/);
  }
  const unresolved = gate("npm exec --package=skills --call 'echo fixture'");
  assert.equal(unresolved.status, 2, unresolved.stderr);
  assert.doesNotMatch(unresolved.stderr, /FIXTURE_TRIAGE/);
  const child = gate("npm exec --package=skills -- other --call fixture");
  assert.equal(child.status, 0, child.stderr);
  assert.match(child.stderr, /FIXTURE_TRIAGE npm:skills/);
});

it("redacts rejected source credentials before CLI output", () => {
  const source = "https://fixture-user:fixture-password@foreign.example/owner/repo";
  for (const installer of ["npx skills add", "claude plugin marketplace add"]) {
    for (const format of [undefined, "cline"] as const) {
      const result = gate(`${installer} '${source}'`, format);
      assert.equal(result.status, format ? 0 : 2);
      const output = result.stdout + result.stderr;
      assert.doesNotMatch(output, /fixture-user|fixture-password/);
      assert.match(output, /https:\/\/\[redacted\]@foreign\.example\/owner\/repo/);
      assert.doesNotMatch(output, /FIXTURE_TRIAGE/);
      if (format) assert.equal(JSON.parse(result.stdout).cancel, true);
    }
  }
});
