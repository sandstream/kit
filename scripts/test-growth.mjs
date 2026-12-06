#!/usr/bin/env node
// The test-growth cap: a change that adds more than LIMIT net new test lines needs a stated reason.
// Tests are cheap to write and expensive to keep, and a branch that grows them by hundreds of lines
// usually tests the same thing many times. Over the cap the check fails, unless a commit on the
// branch carries a `Test-Growth: <reason>` trailer; then it prints the reason and passes.
//
// Only a person may give that reason. A trailer counts only in a commit whose SSH signature
// verifies against a key in .github/kit-human-signers (`ssh-keygen` allowed_signers format), read
// from the base ref, not from the branch, so a branch cannot list its own key. Every agent and the
// owner push from the same GitHub account, so the account, a label, a review or GitHub's
// "verified" badge (web-flow signs API and web commits, which an agent can trigger) cannot tell
// them apart; a key only the owner holds can. Verification is local (`git verify-commit` with that
// file, `gpg.minTrustLevel=fully`), with no network. SSH signatures only: a GPG signature verifies
// against the local keyring, not this file, so it never counts. ADR-0013 (proposed).
//
//   node scripts/test-growth.mjs [--base <ref>] [--limit <n>]
//
// What counts as a test file is TEST_FILE below, anywhere in the tree: `.test.`, `.spec.` and
// `.test-support.` files in any language (`.ts`, `.tsx`, `.mjs`, ...), files under `test/`, `tests/`
// or `__tests__/`, Python's `test_*.py`, `test-*.py` and `*_test.py`, and Go's `*_test.go`. So
// `packages/**` tests and `scripts/` Python tests count, not only `src/**/*.test.ts`.
// src/test-growth-script.test.ts fails when a tracked file that uses a test framework is not
// counted, so a new kind of test file cannot fall outside the cap unnoticed.
//
// Run by scripts/prepush.mjs and by CI (.github/workflows/ci.yml). Git runs through
// execFile, with no shell.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const TEST_GROWTH_LIMIT = 400;

/**
 * A test file or test support file, anywhere in the tree. `kit scope` should share this pattern
 * once both land; until then it is defined here, in the script, which ships nothing to users.
 */
export const TEST_FILE =
  /\.(?:test|spec|test-support)\.|(?:^|\/)(?:tests?|__tests__)\/|(?:^|\/)test[_-][^/]*\.py$|_test\.(?:py|go)$/;

/** Whether `path` (repository-relative, either separator) is a test file. */
export function isTestFile(path) {
  return TEST_FILE.test(path.split("\\").join("/"));
}

/** Net added lines in test files, from `git diff --numstat` output. Binary rows ("-") count 0. */
export function netTestLines(numstat) {
  let net = 0;
  for (const line of numstat.split("\n")) {
    const [added, deleted, path] = line.split("\t");
    if (!path || !isTestFile(path.trim())) continue;
    const a = Number(added);
    const d = Number(deleted);
    if (Number.isFinite(a) && Number.isFinite(d)) net += a - d;
  }
  return net;
}

/** The reasons in `Test-Growth:` trailers of the given commit messages. */
export function growthReasons(messages) {
  const out = [];
  for (const m of messages.matchAll(/^Test-Growth:[ \t]*(\S.*)$/gim)) out.push(m[1].trim());
  return out;
}

function git(cwd, args) {
  return execFileSync("git", args, { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
}

/** The protected allowed-signers file: the keys whose signed `Test-Growth:` reason counts. */
export const HUMAN_SIGNERS = ".github/kit-human-signers";

/** The key lines of an allowed-signers file: not blank, not a `#` comment. */
export function signerLines(text) {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "" && !l.startsWith("#"));
}

/** The allowed-signers file as the base ref holds it, or "" when it has none. */
function signersAt(cwd, base) {
  try {
    return git(cwd, ["show", `${base}:${HUMAN_SIGNERS}`]);
  } catch {
    return "";
  }
}

/** [sha, message] for each commit in `base..HEAD`. */
function branchCommits(cwd, base) {
  const parts = git(cwd, ["log", "-z", "--format=%H%x00%B", `${base}..HEAD`]).split("\0");
  const out = [];
  for (let i = 0; i + 1 < parts.length; i += 2) out.push([parts[i].trim(), parts[i + 1]]);
  return out;
}

/**
 * Whether commit `sha` carries an SSH signature that verifies against the allowed-signers file at
 * `signersFile`. The `-c` options override any config that would point elsewhere; minTrustLevel
 * "fully" refuses a valid signature by a key the file does not list, which git otherwise accepts.
 */
function signedByListedKey(cwd, sha, signersFile) {
  if (!/^gpgsig -----BEGIN SSH SIGNATURE-----$/m.test(git(cwd, ["cat-file", "commit", sha])))
    return false;
  const r = spawnSync(
    "git",
    [
      "-c",
      `gpg.ssh.allowedSignersFile=${signersFile}`,
      "-c",
      "gpg.ssh.program=ssh-keygen",
      "-c",
      "gpg.minTrustLevel=fully",
      "verify-commit",
      sha,
    ],
    { cwd, encoding: "utf8" },
  );
  return r.status === 0 && /Good "git" signature for /.test(r.stderr ?? "");
}

const HOW_TO_SIGN =
  `To give a reason, the owner adds their public SSH signing key to ${HUMAN_SIGNERS} on main ` +
  '(one line: `<email> namespaces="git" ssh-ed25519 AAAA...`), then signs a commit on the branch: ' +
  "`git -c gpg.format=ssh -c user.signingkey=~/.ssh/<key>.pub commit -S --allow-empty " +
  '-m "Test-Growth: <reason>"`.';

/**
 * Check the branch at `cwd` against `base`. Returns { ok, net, limit, reasons, ignored, message }.
 * `reasons` are the `Test-Growth:` reasons from commits signed by a listed key; `ignored` holds the
 * short sha of each commit whose reason did not count. Throws when git cannot compute the diff (no
 * such base), so a caller cannot mistake it for a pass.
 */
export function checkTestGrowth({ cwd, base = "origin/main", limit = TEST_GROWTH_LIMIT }) {
  const net = netTestLines(git(cwd, ["diff", "--numstat", "--no-renames", `${base}...HEAD`]));
  if (net <= limit) {
    return {
      ok: true,
      net,
      limit,
      reasons: [],
      ignored: [],
      message: `${net} net new test lines (cap ${limit})`,
    };
  }
  const keys = signerLines(signersAt(cwd, base));
  const reasons = [];
  const ignored = [];
  const claimed = branchCommits(cwd, base).filter(([, body]) => growthReasons(body).length > 0);
  if (claimed.length > 0) {
    const dir = mkdtempSync(join(tmpdir(), "kit-test-growth-signers-"));
    try {
      const file = join(dir, "allowed_signers");
      writeFileSync(file, keys.join("\n") + "\n");
      for (const [sha, body] of claimed) {
        if (keys.length > 0 && signedByListedKey(cwd, sha, file))
          reasons.push(...growthReasons(body));
        else ignored.push(sha.slice(0, 12));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const notes = ignored.map(
    (sha) =>
      `found a Test-Growth reason in ${sha}, but it is not signed by a key in ${HUMAN_SIGNERS}, ` +
      "so it does not count",
  );
  if (reasons.length > 0) {
    const message = [
      `${net} net new test lines, over the cap of ${limit}. Reason given: ${reasons.join(" | ")}`,
      ...notes,
    ].join("\n");
    return { ok: true, net, limit, reasons, ignored, message };
  }
  const message = [
    `${net} net new test lines, over the cap of ${limit}. Cut duplicated tests, or have a person ` +
      `state why in a \`Test-Growth: <reason>\` trailer of a commit signed by a key in ${HUMAN_SIGNERS}.`,
    ...notes,
    ...(keys.length === 0
      ? [`${HUMAN_SIGNERS} on ${base} lists no key, so no reason counts. ${HOW_TO_SIGN}`]
      : []),
  ].join("\n");
  return { ok: false, net, limit, reasons, ignored, message };
}

function parseCli(argv) {
  const out = { base: "origin/main", limit: TEST_GROWTH_LIMIT };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--base" && argv[i + 1] !== undefined) out.base = argv[++i];
    else if (argv[i] === "--limit" && argv[i + 1] !== undefined) out.limit = Number(argv[++i]);
  }
  return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { base, limit } = parseCli(process.argv.slice(2));
  try {
    const r = checkTestGrowth({ cwd: process.cwd(), base, limit });
    console.log(`${r.ok ? "ok" : "FAIL"}: ${r.message}`);
    process.exit(r.ok ? 0 : 1);
  } catch (err) {
    console.error(`test-growth: could not diff against ${base}: ${err.message}`);
    process.exit(2);
  }
}
