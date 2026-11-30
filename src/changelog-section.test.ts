import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

// Repo root: this compiled test lives at dist/changelog-section.test.js, so the
// repo root is one directory up from dist/.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(REPO_ROOT, "scripts", "changelog-section.mjs");

function run(args: string[]) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
}

// The publish job's step order is load-bearing: the CHANGELOG check only
// protects anything if it runs BEFORE `npm publish`. It originally sat after
// it, so a missing section was caught once the version was already burned on
// npm — published, no release, red job. Pin the order here so that cannot
// silently come back.
describe("publish workflow ordering", () => {
  const wf = readFileSync(join(REPO_ROOT, ".github", "workflows", "publish.yml"), "utf8");
  const stepIndex = (name: string) => wf.indexOf(`- name: ${name}`);

  it("validates the CHANGELOG before publishing to npm", () => {
    const check = stepIndex("Verify the CHANGELOG documents this version");
    const publish = stepIndex("Publish to npm with provenance");
    assert.ok(check !== -1, "the CHANGELOG verification step is missing from publish.yml");
    assert.ok(publish !== -1, "the npm publish step is missing from publish.yml");
    assert.ok(
      check < publish,
      "the CHANGELOG check must precede `npm publish` — otherwise a missing section " +
        "is only caught after the version is already published and unrecoverable",
    );
  });

  it("creates the GitHub release before the SBOM steps that attach to it", () => {
    const release = stepIndex("Create GitHub release");
    const sbom = stepIndex("Generate SBOM (CycloneDX)");
    const attach = stepIndex("Attach SBOMs to GitHub release");
    assert.ok(release !== -1 && sbom !== -1 && attach !== -1);
    assert.ok(release < sbom, "the release must exist before sbom-action tries to attach to it");
    assert.ok(sbom < attach, "SBOMs must be generated before they are attached");
  });

  it("does not swallow failures on the SBOM attach step", () => {
    // A `|| true` here is what let the SBOMs silently reach no release at all
    // for every version through 5.10.0.
    const attach = stepIndex("Attach SBOMs to GitHub release");
    const next = wf.indexOf("      - name:", attach + 10);
    const body = wf.slice(attach, next === -1 ? undefined : next);
    // Comments legitimately mention `|| true` (explaining why it is gone), so
    // only executable lines count.
    const code = body
      .split("\n")
      .filter((l) => !/^\s*#/.test(l))
      .join("\n");
    assert.doesNotMatch(
      code,
      /\|\|\s*true/,
      "the SBOM attach step must fail loudly, not `|| true`",
    );
  });
});

describe("changelog-section", () => {
  it("extracts a version's section from the real CHANGELOG", () => {
    const r = run(["5.10.0"]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /ADR gate adoption/);
    // Verification pointers are appended for release readers.
    assert.match(r.stdout, /git tag -v v5\.10\.0/);
    assert.match(r.stdout, /npm audit signatures/);
  });

  it("stops at the next version heading", () => {
    const r = run(["5.9.0"]);
    assert.equal(r.status, 0, r.stderr);
    // 5.8.0 is the next section down; its content must not bleed in.
    assert.doesNotMatch(r.stdout, /^## \[5\.8\.0\]/m);
  });

  it("covers every published version currently in the CHANGELOG", () => {
    const changelog = readFileSync(join(REPO_ROOT, "CHANGELOG.md"), "utf8");
    // The prerelease suffix is part of the version, not noise after it: `## [6.6.5-rc.1]`
    // used to capture as `6.6.5`, so this test looked for a section that does not exist and
    // failed on the repo's first prerelease heading. publish.yml renders notes for the exact
    // version in package.json, hyphen and all — parse the same shape it will ask for.
    const versions = [...changelog.matchAll(/^## \[?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\]?/gm)].map(
      (m) => m[1],
    );
    assert.ok(versions.length > 0, "no versions parsed out of CHANGELOG.md");
    for (const v of versions) {
      const r = run([v]);
      assert.equal(r.status, 0, `${v}: ${r.stderr}`);
      assert.ok(r.stdout.trim().length > 0, `${v}: empty notes`);
    }
  });

  it("fails loudly on an unknown version rather than emitting empty notes", () => {
    const r = run(["99.99.99"]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /no CHANGELOG section found/);
    assert.equal(r.stdout, "");
  });

  it("exits 2 without a version argument", () => {
    const r = run([]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /usage:/);
  });

  it("keeps the package version releasable — its section must exist", () => {
    const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as {
      version: string;
    };
    const r = run([pkg.version]);
    assert.equal(
      r.status,
      0,
      `package.json is ${pkg.version} but CHANGELOG.md has no section for it — ` +
        `the publish workflow would fail at the release step`,
    );
  });
});

describe("release notes size", () => {
  it("keeps the package version's notes under GitHub's release body limit", () => {
    const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as {
      version: string;
    };
    const r = run([pkg.version]);
    assert.equal(r.status, 0);
    // v7.7.0's section was 135 558 characters; `gh release create` got HTTP 422
    // "body is too long (maximum is 125000 characters)" after npm had published.
    assert.ok(r.stdout.length <= 125_000, `notes are ${r.stdout.length} characters`);
  });

  it("shortens an oversized section at a line break and points to the full changelog", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-changelog-"));
    const line = "- " + "x".repeat(98);
    const body = Array.from({ length: 2000 }, () => line).join("\n");
    const path = join(dir, "CHANGELOG.md");
    writeFileSync(
      path,
      `# Changelog\n\n## [9.9.9]\n\n### Added\n\n${body}\n\n## [9.9.8]\n\n- old\n`,
    );
    const r = run(["9.9.9", path]);
    assert.equal(r.status, 0);
    assert.ok(r.stdout.length <= 125_000, `notes are ${r.stdout.length} characters`);
    assert.match(r.stdout, /The notes are shortened/);
    assert.match(
      r.stdout,
      /Full changelog: https:\/\/github\.com\/sandstream\/kit\/blob\/v9\.9\.9\/CHANGELOG\.md/,
    );
    assert.match(r.stdout, /git tag -v v9\.9\.9/);
    const kept = r.stdout.split("\n").filter((l) => l.startsWith("- x"));
    assert.ok(kept.length > 0 && kept.every((l) => l === line), "a line was cut in the middle");
  });
});

/** Each `- ` entry with its continuation lines, up to the next entry, heading, note or rule. */
function bullets(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split("\n")) {
    if (line.startsWith("- ")) out.push(line);
    else if (/^(### |_|---)/.test(line)) out.push("");
    else if (out.length > 0 && out[out.length - 1] !== "") out[out.length - 1] += `\n${line}`;
  }
  return out.filter((b) => b !== "").map((b) => b.trimEnd());
}

/** The `### name` subsection of rendered notes, without the footer. */
function part(notes: string, name: string): string {
  const body = notes.slice(0, notes.indexOf("\n---\n"));
  const from = body.indexOf(`### ${name}`);
  if (from === -1) return "";
  const next = body.indexOf("\n### ", from + 1);
  return body.slice(from, next === -1 ? undefined : next);
}

function multiLine(tag: string, n: number, width: number): string[] {
  return Array.from(
    { length: n },
    (_, i) => `- ${tag} ${i} ${"a".repeat(width)}\n  continues ${"b".repeat(width)}\n  ends ${i}.`,
  );
}

function runSection(sections: Record<string, string[]>) {
  const dir = mkdtempSync(join(tmpdir(), "kit-changelog-"));
  const path = join(dir, "CHANGELOG.md");
  const body = Object.entries(sections)
    .map(([name, list]) => `### ${name}\n\n${list.join("\n")}\n`)
    .join("\n");
  writeFileSync(path, `# Changelog\n\n## [9.9.9]\n\n${body}\n## [9.9.8]\n\n- old\n`);
  const r = run(["9.9.9", path]);
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}

/** No entry in `notes` is a cut-off piece of one: every one is an original entry, whole. */
function assertWholeBullets(notes: string, original: string[]) {
  const known = new Set(original.map((b) => b.trimEnd()));
  for (const b of bullets(notes.slice(0, notes.indexOf("\n---\n")))) {
    assert.ok(known.has(b), `entry cut in the middle: ${JSON.stringify(b.slice(-80))}`);
  }
}

describe("release notes fit at entry boundaries", () => {
  it("keeps Security whole and shortens the largest other section first", () => {
    const added = multiLine("added", 20, 100);
    const fixed = multiLine("fixed", 600, 100);
    const security = multiLine("security", 40, 100);
    const notes = runSection({ Added: added, Fixed: fixed, Security: security });
    assert.ok(notes.length < 120_000, `notes are ${notes.length} characters`);
    assert.deepEqual(bullets(part(notes, "Security")), security);
    assert.deepEqual(bullets(part(notes, "Added")), added, "a smaller section was shortened");
    const kept = bullets(part(notes, "Fixed"));
    assert.ok(kept.length > 0 && kept.length < fixed.length);
    assert.deepEqual(kept, fixed.slice(0, kept.length), "Fixed must lose trailing entries only");
    assert.match(
      part(notes, "Fixed"),
      new RegExp(`_… and ${fixed.length - kept.length} more entries in the changelog\\._`),
    );
    assert.match(notes, /The notes are shortened/);
    assertWholeBullets(notes, [...added, ...fixed, ...security]);
  });

  it("moves to the next section once the largest is no longer the largest", () => {
    const added = multiLine("added", 300, 100);
    const fixed = multiLine("fixed", 330, 100);
    const security = multiLine("sec", 5, 10);
    const notes = runSection({ Added: added, Fixed: fixed, Security: security });
    assert.ok(notes.length < 120_000, `notes are ${notes.length} characters`);
    assert.match(part(notes, "Added"), /_… and \d+ more entries in the changelog\._/);
    assert.match(part(notes, "Fixed"), /_… and \d+ more entries in the changelog\._/);
    assert.deepEqual(bullets(part(notes, "Security")), security);
    assertWholeBullets(notes, [...added, ...fixed, ...security]);
  });

  it("fits v7.7.0's real notes with all 20 Security entries", () => {
    // v7.7.0's section is 135 436 characters with `### Security` last; cutting from the
    // end kept 1 of its 20 entries and stopped at "…not a path that looks like".
    const changelog = readFileSync(join(REPO_ROOT, "CHANGELOG.md"), "utf8");
    const at = changelog.indexOf("## [7.7.0]");
    const section = changelog.slice(at, changelog.indexOf("\n## [", at + 1));
    assert.ok(section.length > 125_000, "the fixture no longer exceeds the limit");
    const r = run(["7.7.0"]);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.stdout.length < 120_000, `notes are ${r.stdout.length} characters`);
    const security = bullets(part(section, "Security"));
    assert.equal(security.length, 20);
    assert.deepEqual(bullets(part(r.stdout, "Security")), security);
    assert.match(r.stdout, /more entries in the changelog\._/);
    assertWholeBullets(r.stdout, bullets(section));
  });
});
