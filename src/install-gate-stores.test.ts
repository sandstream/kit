/**
 * Mobile store submissions and production over-the-air updates (`install-gate-stores`; ADR-0012
 * class 4; kit-research `efh-masters-anchor-vs-kit`). Each refused command passed `gate-bash` with
 * exit 0 before. The end-to-end block runs the compiled CLI with a Claude Code and a Codex payload.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { irreversibleCommand, irreversibleReason } from "./install-gate-irreversible.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const SUBMITS = [
  "eas submit",
  "eas submit -p ios --latest",
  "eas submit --platform android --path app.aab",
  "eas build:submit -p ios",
  "eas submit:retry",
  "eas build -p ios --auto-submit",
  "eas build -s -p ios",
  "eas build -sp ios",
  "eas build --auto-submit-with-profile=beta",
  "eas build --auto-submit-with-profile beta",
  "npx eas-cli submit -p ios",
  "npx eas-cli@28.2.0 submit -p ios",
  "npx --package eas-cli eas submit",
  "pnpm dlx eas-cli submit",
  "yarn eas submit -p ios",
  "pnpm eas build --auto-submit",
  "sudo -u builder eas submit",
  "bash -c 'eas submit --latest'",
  "cd app && eas submit",
  "fastlane deliver",
  "fastlane deliver --ipa app.ipa --submit_for_review",
  "fastlane deliver submit_build",
  "fastlane deliver --verify_only false",
  "fastlane upload_to_app_store",
  "fastlane pilot upload",
  "fastlane pilot upload --ipa app.ipa",
  "fastlane pilot distribute",
  "fastlane upload_to_testflight",
  "fastlane supply",
  "fastlane supply --aab app.aab --track production",
  "fastlane upload_to_play_store",
  "fastlane --env beta supply",
  "fastlane --env=beta supply",
  "fastlane --env supply supply",
  "fastlane supply --env beta",
  "fastlane run upload_to_testflight",
  "fastlane run upload_to_app_store verify_only:false",
  "bundle exec fastlane deliver",
  "bundle exec fastlane pilot upload",
  "sudo bundle exec fastlane supply",
  "xcrun altool --upload-app -f app.ipa -t ios",
  "xcrun altool --upload-package app.ipa --platform ios",
  "xcrun --sdk iphoneos altool --upload-app -f app.ipa",
  "/Applications/Xcode.app/Contents/Developer/usr/bin/altool --upload-app -f app.ipa",
  "xcrun iTMSTransporter -m upload -assetFile app.ipa",
  "iTMSTransporter -m upload -f app.itmsp",
];

const UPDATES = [
  "eas update --branch production",
  "eas update --branch=production -m fix",
  "eas update --channel production",
  "eas update --channel Production",
  "eas update --branch main",
  "npx eas-cli update --branch production",
  "yarn eas update --channel production",
  "eas update:republish --group abc --destination-channel production",
  "eas update:republish --branch preview --destination-branch production",
  "eas update:republish --channel production",
  "eas update:roll-back-to-embedded --channel production",
  // the target is not in the text
  "eas update",
  "eas update --auto",
  "eas update --branch $BRANCH",
  'eas update --branch "$(git branch --show-current)"',
  "eas update:republish --group abc",
];

const PASSES = [
  "eas build",
  "eas build -p ios --profile production",
  "eas build --platform android --local --output app.aab",
  "eas build:list",
  "eas build --profile staging -m submit",
  "eas submit:list",
  "eas submit:status",
  "eas submit --help",
  "eas update --branch preview",
  "eas update --branch feature/login --message 'to production soon'",
  "eas update --channel staging --environment production",
  "eas update:list --branch production",
  "eas update:view abc",
  "eas update:republish --branch production --destination-branch preview",
  "eas update:configure",
  "eas whoami",
  "npx eas-cli whoami",
  "npx expo start",
  "yarn eas build --profile preview",
  "fastlane test",
  "fastlane --env supply test",
  "fastlane ios build",
  "fastlane gym --scheme App",
  "fastlane match development --readonly",
  "fastlane scan",
  "fastlane lanes",
  "fastlane action upload_to_app_store",
  "fastlane deliver init",
  "fastlane deliver download_metadata",
  "fastlane deliver --verify_only --ipa app.ipa",
  "fastlane deliver --ipa app.ipa --verify_only true",
  "fastlane supply --validate_only --aab app.aab",
  "fastlane supply init",
  "fastlane run upload_to_play_store validate_only:true",
  "fastlane pilot builds",
  "fastlane pilot list",
  "fastlane pilot",
  "bundle exec fastlane test",
  "bundle exec rspec",
  "bundle exec rails server",
  "bundle install",
  "xcrun altool --validate-app -f app.ipa -t ios",
  "xcrun altool --list-apps",
  "xcrun iTMSTransporter -m verify -f app.itmsp",
  "xcrun simctl list",
  "xcrun --sdk iphoneos --show-sdk-path",
  "xcrun notarytool history",
  "git commit -m 'eas submit works now'",
  "echo eas submit",
  "grep -rn 'fastlane deliver' docs",
];

describe("install-gate-stores", () => {
  for (const command of SUBMITS)
    it(`refuses a store submission: ${command}`, () =>
      assert.equal(irreversibleCommand(command)?.kind, "app store submission"));
  for (const command of UPDATES)
    it(`refuses a production or unnamed update: ${command}`, () =>
      assert.equal(irreversibleCommand(command)?.kind, "production deploy"));
  for (const command of PASSES)
    it(`passes: ${command}`, () => assert.equal(irreversibleCommand(command), null));

  it("reads what bundle exec and xcrun run, and keeps what it refused behind sudo", () => {
    assert.equal(irreversibleCommand("bundle exec rm -rf .git")?.named, "rm -r .git");
    assert.equal(irreversibleCommand("sudo bundle exec rm -rf .git")?.named, "rm -r .git");
    assert.equal(irreversibleCommand("sudo -u fastlane git push --force")?.kind, "force push");
    assert.equal(irreversibleCommand("xcrun git push --force")?.kind, "force push");
  });

  it("says a submission leaves the machine, never that it is final, and asks for the person", () => {
    const reason = irreversibleReason(irreversibleCommand("bundle exec fastlane deliver")!);
    assert.match(
      reason,
      /^leaves the machine: app store submission \(fastlane deliver\)\. Ask the person/,
    );
    assert.doesNotMatch(reason, /cannot be undone/);
  });

  it("an update that names no target tells the agent how to name a preview", () => {
    const reason = irreversibleReason(irreversibleCommand("eas update --auto")!);
    assert.match(reason, /names no branch or channel; a preview is named with --branch <name>/);
  });
});

describe("install-gate-stores: compiled gate-bash", () => {
  const cli = join(dirname(fileURLToPath(import.meta.url)), "cli.js");
  let dir = "";
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-stores-"));
  });
  after(() => rmTemp(dir));
  const claude = (command: string) => ({ tool_name: "Bash", tool_input: { command } });
  const codex = (command: string) => ({
    ...claude(command),
    session_id: "s",
    turn_id: "turn-1",
    hook_event_name: "PreToolUse",
    model: "gpt-5",
    tool_use_id: "call-1",
  });
  const cases: Array<[string, number]> = [
    ["eas submit -p ios --latest", 2],
    ["eas update --branch production", 2],
    ["bundle exec fastlane deliver", 2],
    ["xcrun altool --upload-app -f app.ipa -t ios", 2],
    ["eas build -p ios --profile production", 0],
    ["eas update --branch preview", 0],
    ["xcrun altool --validate-app -f app.ipa -t ios", 0],
  ];
  for (const [command, status] of cases)
    for (const [harness, shape] of Object.entries({ "Claude Code": claude, Codex: codex }))
      it(`${harness}: exit ${status} for ${command}`, () => {
        const r = spawnSync(process.execPath, [cli, "gate-bash"], {
          input: JSON.stringify(shape(command)),
          cwd: dir,
          encoding: "utf8",
          env: {
            ...process.env,
            HOME: dir,
            USERPROFILE: dir,
            KIT_NO_UPDATE_CHECK: "1",
            KIT_AUDIT_ANCHOR: "0",
          },
          timeout: 60_000,
        });
        assert.equal(r.status, status, r.stderr);
      });
});
