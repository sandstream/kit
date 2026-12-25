/**
 * The fixture of the `kit setup` tests (setup-flow.test.ts, setup-flow-config.test.ts). Each run uses
 * a disposable HOME and a disposable git repo, so no real ~/.claude file changes. Every run ends with
 * the full check (about 9 s in CI), so the tests are two files: one passed the time limit of a file.
 */
import { beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli, GITIGNORE_CONTENT, type CliResult } from "../cli-run.test-support.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

export const skip = process.platform === "win32" ? "configured commands need a POSIX shell" : false;

const ANSI = /\x1b\[[0-9;]*m/g;
export const plain = (s: string) => s.replace(ANSI, "");

const BASE_TOML = `[secrets]
store = "env"

[secrets.keys]
APP_NAME = { source = "config", value = "my-app" }
`;

interface Fixture {
  dir: string;
  home: string;
}

function makeFixture(): Fixture {
  const root = mkdtempSync(join(tmpdir(), "kit-setup-char-"));
  const dir = join(root, "repo");
  const home = join(root, "home");
  mkdirSync(dir);
  mkdirSync(home);
  execFileSync("git", ["init", "-q", dir]);
  writeFileSync(join(dir, ".gitignore"), GITIGNORE_CONTENT);
  writeFileSync(join(dir, ".kit.toml"), BASE_TOML);
  return { dir, home };
}

/** Runs `kit setup`; no run may end on setup's own flags being unknown to the final check. */
export async function setup(f: Fixture, args: string[]): Promise<CliResult> {
  const r = await runCli(["setup", ...args], f.dir, {
    HOME: f.home,
    USERPROFILE: f.home,
    KIT_WRAPPER_ALLOW_DEV: "1",
  });
  assert.doesNotMatch(r.stdout + r.stderr, /unknown flag/, args.join(" "));
  return r;
}

export function toml(f: Fixture, extra: string): void {
  writeFileSync(join(f.dir, ".kit.toml"), BASE_TOML + extra);
}

/** The step headings that appear in the output, in order. */
function steps(out: string): string[] {
  return plain(out).match(/\[(?:\d\/6|\+)\][^\n]*/g) ?? [];
}

/** Only the step tags, such as "[5/6]" or "[+]". */
export function stepIds(out: string): string[] {
  return steps(out).map((s) => s.slice(0, s.indexOf("]") + 1));
}

export let f: Fixture;
export function useFixture(): void {
  beforeEach(() => {
    f = makeFixture();
  });
  afterEach(() => {
    rmTemp(join(f.dir, ".."));
  });
}
