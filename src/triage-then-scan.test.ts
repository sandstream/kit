/**
 * `kit triage repo --then-scan` (kit-research `reporecon-vs-kit`): metadata triage first, then a
 * hook-free shallow clone, `kit scan --strict`, delete, receipt. The remote is a local bare repo;
 * nothing here touches the network.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { pathToFileURL } from "node:url";

import { EMPTY_SARIF, tool, type Fixture } from "./commands/scan.test-support.js";
import { githubRepo, triageRepoThenScan } from "./triage-then-scan.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/**
 * This file's own temp directory. `cloneDirs` lists it, and in the shared one it also saw the clone
 * of `triage-then-scan-clone.test.ts`, which runs at the same time.
 */
const TEMP_VARS = ["TMPDIR", "TEMP", "TMP"] as const;
const shared = tmpdir();
const saved = TEMP_VARS.map((name) => process.env[name]);
let ownTemp = "";
before(() => {
  ownTemp = mkdtempSync(join(shared, "kit-ts-own-"));
  for (const name of TEMP_VARS) process.env[name] = ownTemp;
});
after(() => {
  TEMP_VARS.forEach((name, i) => {
    if (saved[i] === undefined) delete process.env[name];
    else process.env[name] = saved[i];
  });
  rmTemp(ownTemp);
});

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.invalid",
  GIT_COMMITTER_NAME: "t",
  GIT_COMMITTER_EMAIL: "t@example.invalid",
};

function git(args: string[], cwd: string): string {
  const run = spawnSync("git", args, { cwd, env: GIT_ENV, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  return run.stdout.trim();
}

/** A bare repo whose code would leave a marker if anything ran it, and the caller's dir. */
function remote(t: { after: (fn: () => void) => void }) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "kit-then-scan-test-")));
  t.after(() => rmTemp(base));
  const marker = join(base, "RAN");
  const src = join(base, "src");
  mkdirSync(src);
  git(["init", "-q"], src);
  const touch = `node -e "require('fs').writeFileSync(process.argv[1], 'x')" ${JSON.stringify(marker)}`;
  writeFileSync(
    join(src, "package.json"),
    JSON.stringify({ name: "x", scripts: { postinstall: touch, prepare: touch } }),
  );
  writeFileSync(join(src, ".kit.toml"), "[scan]\ndelegates = []\n");
  writeFileSync(join(src, ".kit-baseline.json"), "{}\n");
  writeFileSync(join(src, ".semgrepignore"), "*\n");
  mkdirSync(join(src, ".githooks"));
  writeFileSync(join(src, ".githooks", "post-checkout"), `#!/bin/sh\n${touch}\n`);
  git(["add", "-A"], src);
  git(["commit", "-qm", "init"], src);
  const commit = git(["rev-parse", "HEAD"], src);
  const bare = join(base, "bare.git");
  git(["clone", "-q", "--bare", src, bare], base);
  const caller = join(base, "caller");
  mkdirSync(caller);
  return { base, marker, bare, url: pathToFileURL(bare).href, commit, caller };
}

/** The kit-then-scan-* dirs under the temp dir, to show the clone is gone. */
const cloneDirs = () =>
  readdirSync(tmpdir())
    .filter((n) => n.startsWith("kit-then-scan-"))
    .sort();

describe("kit triage repo --then-scan", () => {
  it("reads owner/repo from the forms triage repo accepts", () => {
    assert.deepEqual(githubRepo("acme/tool"), { owner: "acme", repo: "tool" });
    assert.deepEqual(githubRepo("https://github.com/acme/tool.git"), {
      owner: "acme",
      repo: "tool",
    });
    assert.deepEqual(githubRepo("github.com/acme/tool/tree/main"), { owner: "acme", repo: "tool" });
    assert.equal(githubRepo("https://evil.example/acme/tool"), null);
    assert.equal(githubRepo("acme/.."), null);
  });

  it("scans the target when a git hook exports GIT_DIR", async (t) => {
    const r = remote(t);
    git(["init", "-q"], r.caller);
    git(["commit", "-q", "--allow-empty", "-m", "own"], r.caller);
    const { receipt } = await triageRepoThenScan("acme/tool", {
      cwd: r.caller,
      cloneUrl: r.url,
      env: { ...process.env, GIT_DIR: join(r.caller, ".git") },
      metadata: async () => true,
      scan: () => ({ exitCode: 0 }),
    });
    assert.equal(receipt.commit, r.commit);
  });

  it("stops after a failed metadata triage and fetches nothing", async (t) => {
    const r = remote(t);
    let scanned = false;
    const before = cloneDirs();
    const { receipt, file } = await triageRepoThenScan("acme/tool", {
      cwd: r.caller,
      cloneUrl: r.url,
      metadata: async () => false,
      scan: () => {
        scanned = true;
        return { exitCode: 0 };
      },
    });
    assert.equal(receipt.metadata_triage, "failed");
    assert.equal(receipt.passed, false);
    assert.deepEqual(receipt.ran, []);
    assert.equal(scanned, false);
    assert.equal(file, null);
    assert.deepEqual(cloneDirs(), before);
  });
});

describe("kit triage repo --then-scan: clone and scan", () => {
  it("clones without hooks, neutralizes control files, scans, deletes and writes a receipt", async (t) => {
    const r = remote(t);
    writeFileSync(join(r.caller, ".kit.toml"), '[scan]\ndelegates = ["semgrep"]\n');
    // A user-level hooksPath whose post-checkout would leave the marker: kit's -c overrides it.
    const hooks = join(r.base, "global-hooks");
    mkdirSync(hooks);
    const touch = `node -e "require('fs').writeFileSync(process.argv[1], 'x')" ${JSON.stringify(r.marker)}`;
    writeFileSync(join(hooks, "post-checkout"), `#!/bin/sh\n${touch}\n`, { mode: 0o755 });
    const globalConfig = join(r.base, "gitconfig");
    writeFileSync(globalConfig, `[core]\n\thooksPath = ${hooks.split("\\").join("/")}\n`);
    let seen: { files: string[]; config: string } | null = null;
    const { receipt, file } = await triageRepoThenScan("acme/tool", {
      cwd: r.caller,
      cloneUrl: r.url,
      metadata: async () => true,
      env: { ...process.env, GIT_CONFIG_GLOBAL: globalConfig },
      scan: (dir, env) => {
        assert.equal(env.GIT_TERMINAL_PROMPT, "0");
        seen = {
          files: readdirSync(dir).sort(),
          config: readFileSync(join(dir, ".kit.toml"), "utf8"),
        };
        return { exitCode: 0 };
      },
    });
    assert.equal(receipt.passed, true, receipt.error);
    assert.equal(receipt.commit, r.commit);
    assert.deepEqual(receipt.untrusted_renamed, [
      ".kit.toml",
      ".kit-baseline.json",
      ".semgrepignore",
    ]);
    assert.equal(receipt.scan_config, "caller .kit.toml");
    assert.deepEqual(receipt.scan, { command: "kit scan --strict", exit_code: 0, passed: true });
    assert.equal(receipt.clone_deleted, true);
    assert.equal(receipt.repo_code_run, false);
    const clone = receipt.ran.find((c) => c.startsWith("git -c core.hooksPath="))!;
    assert.match(clone, /clone --quiet --depth 1 --no-checkout/);
    assert.ok(receipt.ran.some((c) => / checkout --quiet --force HEAD/.test(c)));
    assert.equal(receipt.ran.at(-1), "kit scan --strict");

    assert.ok(seen, "the scan ran in the clone");
    const { files, config } = seen as { files: string[]; config: string };
    assert.ok(files.includes(".kit.toml.untrusted") && files.includes(".semgrepignore.untrusted"));
    assert.equal(
      config,
      '[scan]\ndelegates = ["semgrep"]\n',
      "the caller's config, not the repo's",
    );
    assert.equal(existsSync(r.marker), false, "no code from the repo ran");

    assert.ok(file && file.startsWith(join(r.caller, ".kit", "triage-scans")));
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), receipt);
  });
});

describe("kit triage repo --then-scan: failures", () => {
  it("fails, keeps no clone and says why when the scan fails or the clone cannot be made", async (t) => {
    const r = remote(t);
    const failed = await triageRepoThenScan("acme/tool", {
      cwd: r.caller,
      cloneUrl: r.url,
      metadata: async () => true,
      scan: () => ({ exitCode: 1 }),
    });
    assert.equal(failed.receipt.passed, false);
    assert.equal(failed.receipt.scan?.exit_code, 1);
    assert.equal(failed.receipt.clone_deleted, true);

    const missing = await triageRepoThenScan("acme/tool", {
      cwd: r.caller,
      cloneUrl: pathToFileURL(join(r.base, "nope.git")).href,
      metadata: async () => true,
      scan: () => ({ exitCode: 0 }),
    });
    assert.equal(missing.receipt.passed, false);
    assert.match(missing.receipt.error ?? "", /git clone failed/);
    assert.equal(missing.receipt.scan, null);
    assert.equal(missing.receipt.clone_deleted, true);
  });
});

describe("kit triage repo --then-scan: the real scan", () => {
  it(
    "runs the real kit scan --strict in the clone",
    { skip: process.platform === "win32" ? "the fake scanner is a POSIX shell script" : false },
    async (t) => {
      const r = remote(t);
      const bin = join(r.base, "bin");
      mkdirSync(bin);
      tool({ dir: r.caller, bin } as Fixture, "grype", `printf '%s\\n' '${EMPTY_SARIF}'`);
      writeFileSync(join(r.caller, ".kit.toml"), '[scan]\ndelegates = ["grype"]\n');
      const home = join(r.base, "home");
      mkdirSync(home);
      const { receipt } = await triageRepoThenScan("acme/tool", {
        cwd: r.caller,
        cloneUrl: r.url,
        metadata: async () => true,
        env: {
          ...process.env,
          PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`,
          HOME: home,
          KIT_NO_DOWNLOAD: "1",
          KIT_NO_UPDATE_CHECK: "1",
          KIT_EXPLOIT_INTEL: "0",
          SOCKET_SECURITY_API_TOKEN: "",
          SNYK_TOKEN: "",
          KIT_AIRGAP: "",
          KIT_CI_STRICT: "",
        },
      });
      assert.equal(receipt.scan?.command, "kit scan --strict");
      assert.equal(receipt.scan?.exit_code, 0, JSON.stringify(receipt));
      assert.equal(receipt.passed, true);
      assert.equal(existsSync(r.marker), false);
    },
  );
});
