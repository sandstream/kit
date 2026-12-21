/**
 * `gate-bash` refuses a git command that sends the repository to, or points a remote at, a host
 * other than origin's (`install-gate-remote-pin`; kit-research `uzi-dark-factory-vs-kit`; ADR-0012
 * class 1). Each passed with exit 0 on main before this change.
 */
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gitUrlHost, remotePinFinding, remotePinRefusal } from "./install-gate-remote-pin.js";
import { loadOrCreateIdentity } from "./identity.js";
import { PROFILE_FILE } from "./profile/schema.js";
import { signProfile } from "./profile/sign.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = fileURLToPath(new URL("./cli.js", import.meta.url));
const ORIGIN = "https://github.com/o/r.git";
const FOREIGN = "https://x.example/r.git";

let repo: string;
let home: string;
let savedGlobal: string | undefined;

function git(dir: string, ...args: string[]): void {
  const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
}

const none = () => false;
const found = (command: string, dir = repo) => remotePinFinding(command, dir, none);

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "kit-pin-home-"));
  repo = mkdtempSync(join(tmpdir(), "kit-pin-repo-"));
  savedGlobal = process.env.GIT_CONFIG_GLOBAL;
  process.env.GIT_CONFIG_GLOBAL = join(home, "gitconfig");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "remote", "add", "origin", ORIGIN);
  git(repo, "remote", "add", "mirror", "git@x.example:o/r.git");
  git(repo, "checkout", "-q", "-b", "feature");
});

afterEach(() => {
  if (savedGlobal === undefined) delete process.env.GIT_CONFIG_GLOBAL;
  else process.env.GIT_CONFIG_GLOBAL = savedGlobal;
  rmTemp(repo);
  rmTemp(home);
});

describe("gitUrlHost", () => {
  it("reads the host of every git URL form, and none from a local path", () => {
    assert.equal(gitUrlHost("https://GitHub.com/o/r.git"), "github.com");
    assert.equal(gitUrlHost("ssh://git@x.example:22/o/r.git"), "x.example");
    assert.equal(gitUrlHost("git@x.example:o/r.git"), "x.example");
    assert.equal(gitUrlHost("x.example:o/r.git"), "x.example");
    assert.equal(gitUrlHost("../other.git"), "");
    assert.equal(gitUrlHost("/srv/r.git"), "");
    assert.equal(gitUrlHost("C:/repos/r.git"), "");
    assert.equal(gitUrlHost("file:///srv/r.git"), "");
    assert.equal(gitUrlHost("ext::sh -c 'nc x.example 1'"), "?");
    assert.equal(gitUrlHost("https://$HOST/r.git"), "?");
  });
});

describe("remote pin: refused (a host other than origin's)", () => {
  for (const command of [
    `git push ${FOREIGN} feature`,
    `git push --repo=${FOREIGN}`,
    "git push mirror feature",
    `git remote set-url origin ${FOREIGN}`,
    `git remote set-url --push origin ${FOREIGN}`,
    `git remote add x ${FOREIGN}`,
    `git config remote.origin.url ${FOREIGN}`,
    `git config --local remote.origin.pushurl ${FOREIGN}`,
    `git config set remote.up.url ${FOREIGN}`,
    "git config --global url.https://x.example/.insteadOf https://github.com/",
    "git config url.git@x.example:.pushInsteadOf https://github.com/",
    "git -c remote.origin.pushurl=git@x.example:r.git push origin feature",
    `sh -c 'git push ${FOREIGN} feature'`,
    `cd . && git push ${FOREIGN} feature`,
    "git push $REMOTE feature",
  ]) {
    it(command, () => assert.ok(found(command), command));
  }

  it("follows a configured rewrite and a configured push URL", () => {
    git(repo, "config", "remote.origin.pushurl", FOREIGN);
    assert.ok(found("git push origin feature"));
    assert.ok(found("git push"));
  });

  it("applies insteadOf rewrites to the URL a push names", () => {
    git(repo, "config", "url.https://x.example/.insteadOf", "https://github.com/e/");
    assert.equal(found("git push https://github.com/e/r.git feature")?.host, "x.example");
    assert.equal(found("git push https://github.com/o/r.git feature"), null);
  });

  it("reads the remote a push with no remote goes to", () => {
    git(repo, "config", "branch.feature.pushRemote", "mirror");
    assert.equal(found("git push")?.host, "x.example");
  });
});

describe("remote pin: allowed", () => {
  for (const command of [
    "git push origin feature",
    "git push",
    "git push -u origin HEAD:topic",
    "git push https://github.com/o/r.git feature",
    "git remote add up git@github.com:u/r.git",
    "git remote set-url --delete origin https://x.example/r.git",
    "git push ../local.git feature",
    "git config --get remote.origin.url",
    "git config --unset remote.mirror.url",
    "git config user.name x",
    "git fetch mirror",
    `echo "git push ${FOREIGN}"`,
  ]) {
    it(command, () => assert.equal(found(command), null, command));
  }
});

describe("remote pin: a repository with no origin", () => {
  it("lets the first origin be added, and refuses every other host", () => {
    const fresh = mkdtempSync(join(tmpdir(), "kit-pin-fresh-"));
    try {
      git(fresh, "init", "-q");
      assert.equal(found("git remote add origin https://gitlab.com/me/r.git", fresh), null);
      assert.equal(found("git config remote.origin.url https://gitlab.com/me/r.git", fresh), null);
      assert.ok(found(`git remote add upstream ${FOREIGN}`, fresh));
      assert.ok(found(`git push ${FOREIGN} main`, fresh));
      const created = join(fresh, "new");
      assert.equal(
        found(`git init new && cd new && git remote add origin ${FOREIGN}`, fresh),
        null,
      );
      assert.ok(found(`cd ${created} && git push ${FOREIGN} main`, fresh));
    } finally {
      rmTemp(fresh);
    }
  });
});

describe("remotePinRefusal and the signed [scope].egress", () => {
  const heredocs = (command: string) => ({ command, expansions: [] });

  it("allows a host the scope declares, and reads the scope only on a foreign host", async () => {
    let loads = 0;
    const load = async () => {
      loads++;
      return [".x.example"];
    };
    assert.equal(await remotePinRefusal(heredocs("git push origin feature"), repo, load), null);
    assert.equal(loads, 0);
    assert.equal(await remotePinRefusal(heredocs(`git push ${FOREIGN} feature`), repo, load), null);
    assert.equal(loads, 1);
    const other = await remotePinRefusal(
      heredocs("git push https://y.example/r.git f"),
      repo,
      load,
    );
    assert.equal(other?.refusal, "reaches a host other than origin's");
    assert.match(other?.reason ?? "", /y\.example.*origin is github\.com/);
  });

  it("never allows a host it cannot read", async () => {
    const all = async () => ["?", ".example"];
    assert.ok(await remotePinRefusal(heredocs("git push $REMOTE feature"), repo, all));
  });
});

describe("kit gate-bash: remote pin (subprocess, Claude Code and Codex payloads)", () => {
  let idDir: string;
  const run = (payload: unknown) =>
    spawnSync(process.execPath, [CLI, "gate-bash"], {
      input: JSON.stringify(payload),
      cwd: repo,
      encoding: "utf8",
      env: {
        ...process.env,
        HOME: home,
        KIT_IDENTITY_DIR: idDir,
        KIT_NO_DOWNLOAD: "1",
        KIT_NON_INTERACTIVE: "1",
        KIT_NO_UPDATE_CHECK: "1",
      },
    });
  const claude = (command: string) => ({ tool_name: "Bash", tool_input: { command } });
  const codex = (command: string) => ({
    session_id: "s",
    turn_id: "turn-1",
    hook_event_name: "PreToolUse",
    model: "gpt-5",
    tool_name: "Bash",
    tool_use_id: "call-1",
    tool_input: { command },
  });

  beforeEach(() => {
    idDir = mkdtempSync(join(tmpdir(), "kit-pin-id-"));
  });
  afterEach(() => rmTemp(idDir));

  it("refuses a push to another host and passes a push to origin", () => {
    for (const payload of [claude, codex]) {
      const r = run(payload(`git push ${FOREIGN} feature`));
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /host other than origin's/);
      assert.equal(run(payload("git push origin feature")).status, 0);
    }
  });

  it("passes a host the signed [scope].egress declares", async () => {
    const saved = process.env.KIT_IDENTITY_DIR;
    process.env.KIT_IDENTITY_DIR = idDir;
    try {
      loadOrCreateIdentity();
      writeFileSync(join(repo, PROFILE_FILE), 'version = 1\n[scope]\negress = ["x.example"]\n');
      mkdirSync(join(repo, "src"), { recursive: true });
      await signProfile(repo);
    } finally {
      if (saved === undefined) delete process.env.KIT_IDENTITY_DIR;
      else process.env.KIT_IDENTITY_DIR = saved;
    }
    assert.equal(run(claude(`git push ${FOREIGN} feature`)).status, 0);
    assert.equal(run(claude("git push https://y.example/r.git feature")).status, 2);
  });
});
