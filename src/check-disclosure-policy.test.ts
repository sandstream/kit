import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { checkDisclosurePolicy, findDisclosurePolicies } from "./check-disclosure-policy.js";

function project(t: TestContext, files: Record<string, string> = {}): string {
  const root = mkdtempSync(join(tmpdir(), "kit-disclosure-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, content] of Object.entries(files)) {
    const target = join(root, ...path.split("/"));
    mkdirSync(join(target, ".."), { recursive: true });
    writeFileSync(target, content);
  }
  return root;
}

const POLICY = "Report vulnerabilities through GitHub private vulnerability reporting.\n";

describe("vulnerability disclosure policy row", () => {
  it("warns with a one-line suggestion when the project has none", async (t) => {
    const row = await checkDisclosurePolicy(project(t, { "README.md": "# x\n" }));
    assert.equal(row.name, "vulnerability disclosure policy");
    assert.equal(row.category, "governance");
    assert.equal(row.status, "warn");
    assert.equal(row.severity, "low");
    assert.match(
      row.detail,
      /^no SECURITY\.md \(root, \.github\/, docs\/\) or security\.txt found/,
    );
    assert.match(row.suggestion ?? "", /^Add SECURITY\.md .*security\.txt \(RFC 9116\)\.$/);
    assert.doesNotMatch(row.suggestion ?? "", /\n/);
  });

  for (const path of ["SECURITY.md", ".github/SECURITY.md", "docs/security.md", "Security.rst"])
    it(`passes on ${path}`, async (t) => {
      const row = await checkDisclosurePolicy(project(t, { [path]: POLICY }));
      assert.equal(row.status, "pass");
      assert.equal(row.detail, path);
    });

  for (const path of [
    ".well-known/security.txt",
    "public/.well-known/security.txt",
    "security.txt",
  ])
    it(`passes on a security.txt at ${path}`, async (t) => {
      const row = await checkDisclosurePolicy(
        project(t, { [path]: "Contact: mailto:x@example.org\n" }),
      );
      assert.equal(row.status, "pass");
      assert.equal(row.detail, path);
    });

  it("does not count an empty file as a policy", async (t) => {
    const row = await checkDisclosurePolicy(project(t, { "SECURITY.md": "" }));
    assert.equal(row.status, "warn");
    assert.equal(row.detail, "empty: SECURITY.md");
  });

  it("ignores a SECURITY.md outside the three places GitHub reads, and a directory of that name", (t) => {
    const root = project(t, { "src/SECURITY.md": POLICY, "SECURITY/readme.md": POLICY });
    assert.deepEqual(findDisclosurePolicies(root), []);
  });

  it("lists every policy it finds, in search order", (t) => {
    const root = project(t, { "SECURITY.md": POLICY, ".github/SECURITY.md": POLICY });
    assert.deepEqual(
      findDisclosurePolicies(root).map((f) => f.path),
      ["SECURITY.md", ".github/SECURITY.md"],
    );
  });
});
