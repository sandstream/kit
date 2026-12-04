import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const script = resolve(root, "scripts", "lockfile-changed-packages.sh");

/** Runs the parser over a lockfile diff, the way triage-deps.yml does. */
function changed(diff: string): string[] {
  const out = execFileSync("bash", [script], { input: diff, encoding: "utf8" });
  return out.split("\n").filter(Boolean);
}

const resolved = (sign: string, path: string) =>
  `${sign}      "resolved": "https://registry.npmjs.org/${path}",`;

// bash and POSIX sed are what the Linux and macOS jobs run; the Windows shards have neither reliably.
const posixOnly = { skip: process.platform === "win32" };

describe("lockfile-changed-packages.sh: what triage-deps triages", () => {
  it(
    "reports each added package at its exact version, scoped packages with their scope",
    posixOnly,
    () => {
      const diff = [
        "--- a/package-lock.json",
        "+++ b/package-lock.json",
        resolved("-", "zod/-/zod-4.3.6.tgz"),
        resolved("+", "zod/-/zod-4.6.7.tgz"),
        resolved("+", "@modelcontextprotocol/sdk/-/sdk-1.33.0.tgz"),
        resolved("+", "zod/-/zod-4.6.7.tgz"),
        resolved(" ", "context-only/-/context-only-1.0.0.tgz"),
      ].join("\n");
      assert.deepEqual(changed(diff), ["@modelcontextprotocol/sdk@1.33.0", "zod@4.6.7"]);
    },
  );

  it(
    "keeps pre-release versions and prints nothing for a diff without additions",
    posixOnly,
    () => {
      assert.deepEqual(changed(resolved("+", "@scope/pkg/-/pkg-2.0.0-rc.1.tgz")), [
        "@scope/pkg@2.0.0-rc.1",
      ]);
      assert.deepEqual(changed(resolved("-", "gone/-/gone-1.0.0.tgz")), []);
      assert.deepEqual(changed(""), []);
    },
  );
});

describe("triage-deps.yml: nothing reaches main around the gate", () => {
  const workflow = readFileSync(resolve(root, ".github", "workflows", "triage-deps.yml"), "utf8");

  it("uses the parser, so scoped packages and exact versions are triaged", () => {
    assert.match(workflow, /bash scripts\/lockfile-changed-packages\.sh/);
    // The name check must accept what the parser emits, or every package is skipped.
    assert.match(workflow, /\(@\[0-9A-Za-z\.\+-\]\+\)\?\$/);
  });

  it("never cuts the list short: past the cap the job fails instead", () => {
    assert.doesNotMatch(workflow, /head -\d+/);
    assert.match(workflow, /COUNT" -gt \d+ \]; then[\s\S]*?exit 1/);
  });

  /**
   * Dependabot PR #1204 passed this job with typescript-eslint@8.74.0, six days old, while
   * `kit triage npm` held it for the 14-day cooling period. The cooling period runs in kit's
   * TypeScript after triage.py (`applyCooling`), and the job called triage.py alone. Run inside the
   * PR's checkout, kit would skip the check too: a version the lockfile pins is not cooled, and the
   * PR's lockfile pins the bump. So the job runs kit built from the base branch, in that checkout.
   */
  it("applies kit's cooling period: kit triage npm from the base branch, not triage.py", () => {
    assert.doesNotMatch(workflow, /triage\.py npm/);
    assert.match(workflow, /git worktree add --detach "\$KIT_BASE" "origin\/\$\{BASE_REF\}"/);
    assert.match(workflow, /cd "\$KIT_BASE"[^\n]*node dist\/cli\.js triage "\$eco" "\$dep"/);
    // The verdict is the exit code: HELD, FAILED and INCOMPLETE all exit non-zero.
    assert.match(workflow, /if \[ "\$RC" -ne 0 \]; then/);
    assert.doesNotMatch(workflow, /KIT_COOLING_ENFORCE|KIT_MIN_RELEASE_AGE_DAYS/);
  });

  /**
   * The job kept one list for every ecosystem and triaged each entry with `kit triage npm`, so a
   * requirements.txt line was checked against the npm registry, or passed under an unrelated npm
   * package of the same name. The pip parser also kept only the text before the first `=`, so the
   * version pip installs was never triaged.
   */
  it("triages pip requirements with kit triage pip, as name==version, in their own list", () => {
    assert.doesNotMatch(workflow, /cut -d= -f1/);
    assert.doesNotMatch(workflow, /NEW_DEPS="\$NEW_DEPS \$PIP_DEPS"/);
    assert.match(workflow, /echo "pip=\$PIP_FLAT" >> "\$GITHUB_OUTPUT"/);
    assert.match(workflow, /PIP_DEPS: \$\{\{ steps\.detect\.outputs\.pip \}\}/);
    assert.match(workflow, /for dep in \$PIP_DEPS; do[\s\S]*?==[\s\S]*?triage_one pip "\$dep"/);
    assert.match(workflow, /for dep in \$NPM_DEPS; do[\s\S]*?triage_one npm "\$dep"/);
    // A requirement that is not an exact pin has no version to triage: the job fails, not skips.
    assert.match(workflow, /is not pinned as name==version[^\n]*\n\s+exit 1/);
    // `name[extra]==1` is a glob pattern to an unquoted `for`: both steps turn globbing off.
    assert.equal(workflow.match(/^\s+set -f\b/gm)?.length, 2);
  });

  // Dependabot PR #1204 brought @types/node@22.20.7 in at 5 days old: the loop skipped @types/*.
  it("triages @types/* like any other package, cooling period included", () => {
    assert.doesNotMatch(workflow, /@types\/[^\n]*continue/);
  });
});

describe("dependabot.yml: no PR the cooling period refuses", () => {
  const config = readFileSync(resolve(root, ".github", "dependabot.yml"), "utf8");
  const entry = (ecosystem: string) =>
    config.split(/\n {2}- package-ecosystem: /).find((e) => e.startsWith(`"${ecosystem}"`)) ?? "";

  // #1203 and #1204 bumped to releases days old; kit's own rule holds them for 14 days.
  it("waits 14 days before proposing an npm or GitHub Actions release", () => {
    for (const ecosystem of ["npm", "github-actions"]) {
      assert.match(entry(ecosystem), /\n {4}cooldown:\n {6}default-days: 14\n/, ecosystem);
    }
  });
});
