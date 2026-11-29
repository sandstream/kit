import assert from "node:assert/strict";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { auditFixture } from "./audit-concurrency.test-support.js";
import { npmScopeGap, readNpmAuditScope } from "./npm-audit-scope.js";

function put(root: string, file: string, value: unknown): void {
  writeFileSync(join(root, file), JSON.stringify(value));
}

const modern = {
  lockfileVersion: 3,
  packages: { "": {}, "node_modules/example": { version: "1.0.0" } },
};

it("uses npm-shrinkwrap first and requires the same reported inventory", (t) => {
  const { project } = auditFixture(t);
  put(project, "package-lock.json", { lockfileVersion: 3, packages: { "": {} } });
  put(project, "npm-shrinkwrap.json", modern);
  const scope = readNpmAuditScope(project);
  assert.ok(!("status" in scope));
  assert.equal(scope.file, "npm-shrinkwrap.json");
  assert.equal(scope.inventory, 1);
  assert.equal(npmScopeGap(project, scope, 1), undefined);
  assert.match(npmScopeGap(project, scope, 0)?.reason ?? "", /inventory does not match/);
  put(project, "npm-shrinkwrap.json", { ...modern, name: "changed" });
  assert.match(npmScopeGap(project, scope, 1)?.reason ?? "", /changed during/);
});

it("counts legacy nested packages and rejects unsupported or incomplete lockfile data", (t) => {
  const { project } = auditFixture(t);
  const file = "package-lock.json";
  put(project, file, {
    lockfileVersion: 1,
    dependencies: { a: { version: "1.0.0", dependencies: { b: { version: "2.0.0" } } } },
  });
  const scope = readNpmAuditScope(project);
  assert.ok(!("status" in scope));
  assert.equal(scope.inventory, 2);
  assert.equal(npmScopeGap(project, scope, 2), undefined);
  put(project, file, { lockfileVersion: 9, packages: {} });
  assert.equal((readNpmAuditScope(project) as { status?: string }).status, "unsupported");
  put(project, file, { lockfileVersion: 3, packages: {} });
  assert.equal((readNpmAuditScope(project) as { status?: string }).status, "malformed");
});

it("requires a recoverable legacy package version even when the reported count agrees", (t) => {
  const { project } = auditFixture(t);
  const file = "package-lock.json";
  const entry = { version: "1.0.0", resolved: "https://example.test/archive.tgz" };
  put(project, file, { lockfileVersion: 1, dependencies: { example: entry } });
  const scope = readNpmAuditScope(project);
  assert.ok(!("status" in scope));
  assert.equal(scope.inventory, 1);
  assert.equal(npmScopeGap(project, scope, 1)?.status, "partial");
  const named = { ...entry, resolved: "https://example.test/example/-/example-1.0.0.tgz" };
  put(project, file, { lockfileVersion: 1, dependencies: { example: named } });
  const resolved = readNpmAuditScope(project);
  assert.ok(!("status" in resolved));
  assert.equal(npmScopeGap(project, resolved, 1), undefined);
});

it("binds modern workspace links to versioned package records", (t) => {
  const { project } = auditFixture(t);
  const file = "package-lock.json";
  const packages = {
    "": {},
    "node_modules/app": { link: true, resolved: "packages/app" },
    "packages/app": { name: "app", version: "1.0.0" },
  };
  mkdirSync(join(project, "packages", "app"), { recursive: true });
  put(project, "packages/app/package.json", { name: "app", version: "1.0.0" });
  put(project, file, { lockfileVersion: 3, packages });
  const linked = readNpmAuditScope(project);
  assert.ok(!("status" in linked));
  assert.equal(npmScopeGap(project, linked, 2), undefined);
  put(project, "packages/app/package.json", { name: "app", version: "2.0.0" });
  assert.equal(npmScopeGap(project, linked, 2)?.status, "partial");
  put(project, "packages/app/package.json", { name: "app", version: "1.0.0" });
  put(project, file, {
    lockfileVersion: 3,
    packages: { ...packages, "packages/app": { name: "app" } },
  });
  const unversioned = readNpmAuditScope(project);
  assert.ok(!("status" in unversioned));
  assert.equal(npmScopeGap(project, unversioned, 2)?.status, "partial");
});

it("refuses a replacement lockfile even when it contains identical bytes", (t) => {
  const { project } = auditFixture(t);
  const file = "package-lock.json";
  const replacement = "replacement.json";
  put(project, file, modern);
  const scope = readNpmAuditScope(project);
  assert.ok(!("status" in scope));
  put(project, replacement, modern);
  renameSync(join(project, replacement), join(project, file));
  assert.match(npmScopeGap(project, scope, 1)?.reason ?? "", /changed during/);
});
