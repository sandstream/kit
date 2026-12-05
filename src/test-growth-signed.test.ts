import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { git } from "./post-pull-audit.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// A `Test-Growth:` reason lifts the test-growth cap only in a commit signed by a key listed in
// .github/kit-human-signers on the base ref (kit-research review-loop-scope-creep-vs-kit, G4;
// ADR-0013). Each case builds a fixture repository and signs with throwaway keys made here.

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(root, "scripts", "test-growth.mjs");

interface Result {
  ok: boolean;
  reasons: string[];
  ignored: string[];
  message: string;
}
interface Lib {
  checkTestGrowth(o: { cwd: string; base?: string }): Result;
  signerLines(text: string): string[];
  HUMAN_SIGNERS: string;
}

async function lib(): Promise<Lib> {
  return (await import(pathToFileURL(SCRIPT).href)) as Lib;
}

// Windows runners and most Linux and macOS machines ship OpenSSH; a machine without it cannot
// sign or verify an SSH signature, so these cases skip there instead of failing.
const keygen = spawnSync("ssh-keygen", ["-?"], { encoding: "utf8" });
const noKeygen =
  (keygen.error as NodeJS.ErrnoException | undefined)?.code === "ENOENT"
    ? "ssh-keygen is not on PATH, so no SSH signature can be made or verified here"
    : false;

const lines = (n: number) => Array.from({ length: n }, (_, i) => `// line ${i}`).join("\n") + "\n";

let dir: string;
let repo: string;
const key = { owner: "", agent: "" };

function makeKey(name: string): string {
  const path = join(dir, name);
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", name, "-f", path]);
  return path;
}

const signer = (keyPath: string) =>
  `owner@example.com namespaces="git" ${readFileSync(`${keyPath}.pub`, "utf8").trim()}\n`;

/** Commit `files` with `message`; signed with the private key at `signWith` when given. */
function commit(message: string, files: Record<string, string>, signWith?: string): string {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), content);
  }
  git(repo, "add", "-A");
  const sign = signWith
    ? ["-c", "gpg.format=ssh", "-c", `user.signingkey=${signWith}`, "commit", "-S"]
    : ["commit", "--no-gpg-sign"];
  git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", ...sign, "-q", "-m", message);
  return git(repo, "rev-parse", "HEAD");
}

/** A branch off `from` adding 450 test lines in a commit that states a reason. */
function overCap(
  name: string,
  from: string,
  signWith?: string,
  extra: Record<string, string> = {},
) {
  git(repo, "checkout", "-q", "-b", name, from);
  return commit(
    "add tests\n\nTest-Growth: one fixture per grammar rule",
    { [`src/${name}.test.ts`]: lines(450), ...extra },
    signWith,
  );
}

describe("a Test-Growth reason counts only when a listed key signed it", { skip: noKeygen }, () => {
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-test-growth-signed-"));
    key.owner = makeKey("owner");
    key.agent = makeKey("agent");
    repo = join(dir, "repo");
    mkdirSync(repo);
    git(repo, "init", "-q", "-b", "main");
    commit("base", {
      "src/a.test.ts": lines(10),
      ".github/kit-human-signers": "# keys\n" + signer(key.owner),
    });
    git(repo, "branch", "comments-only", "main");
    git(repo, "checkout", "-q", "comments-only");
    commit("no keys", { ".github/kit-human-signers": "# keys go here\n\n" });
  });

  after(() => rmTemp(dir));

  it("ignores a reason in an unsigned commit, and names the commit", async () => {
    const { checkTestGrowth } = await lib();
    const sha = overCap("unsigned", "main");
    const r = checkTestGrowth({ cwd: repo, base: "main" });
    assert.equal(r.ok, false);
    assert.deepEqual(r.ignored, [sha.slice(0, 12)]);
    assert.match(
      r.message,
      new RegExp(
        `found a Test-Growth reason in ${sha.slice(0, 12)}, but it is not signed by a key`,
      ),
    );
    assert.doesNotMatch(r.message, /lists no key/);
  });

  it("ignores a reason signed by a key the file does not list", async () => {
    const { checkTestGrowth } = await lib();
    const sha = overCap("unlisted", "main", key.agent);
    assert.match(git(repo, "cat-file", "commit", sha), /BEGIN SSH SIGNATURE/);
    const r = checkTestGrowth({ cwd: repo, base: "main" });
    assert.equal(r.ok, false);
    assert.deepEqual(r.reasons, []);
    assert.match(r.message, /so it does not count/);
  });

  it("counts a reason signed by a listed key", async () => {
    const { checkTestGrowth } = await lib();
    overCap("listed", "main", key.owner);
    const r = checkTestGrowth({ cwd: repo, base: "main" });
    assert.equal(r.ok, true, r.message);
    assert.deepEqual(r.reasons, ["one fixture per grammar rule"]);
    const cli = spawnSync(process.execPath, [SCRIPT, "--base", "main"], {
      cwd: repo,
      encoding: "utf8",
    });
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    assert.match(cli.stdout, /Reason given: one fixture per grammar rule/);
  });

  it("reads the file from the base, so a branch cannot list its own key", async () => {
    const { checkTestGrowth } = await lib();
    overCap("self-listed", "main", key.agent, {
      ".github/kit-human-signers": signer(key.owner) + signer(key.agent),
    });
    const r = checkTestGrowth({ cwd: repo, base: "main" });
    assert.equal(r.ok, false);
    assert.match(r.message, /so it does not count/);
  });

  it("with a file of comments only, counts no reason and says how to add a key", async () => {
    const { checkTestGrowth, signerLines } = await lib();
    assert.deepEqual(signerLines("# keys go here\n\n"), []);
    overCap("no-keys", "comments-only", key.owner);
    const r = checkTestGrowth({ cwd: repo, base: "comments-only" });
    assert.equal(r.ok, false);
    assert.match(r.message, /lists no key, so no reason counts/);
    assert.match(r.message, /adds their public SSH signing key to \.github\/kit-human-signers/);
    assert.match(r.message, /commit -S --allow-empty -m "Test-Growth: <reason>"/);
  });
});

describe(".github/kit-human-signers as shipped", () => {
  it("exists, documents its format, and every line it lists is a principal and a public key", async () => {
    const { HUMAN_SIGNERS, signerLines } = await lib();
    const text = readFileSync(join(root, HUMAN_SIGNERS), "utf8");
    assert.match(text, /allowed_signers/);
    for (const line of signerLines(text))
      assert.match(
        line,
        /^\S+\s+(?:\S+\s+)?(?:ssh-|sk-|ecdsa-)\S+\s+[A-Za-z0-9+/]+=*(?:\s|$)/,
        line,
      );
  });
});
