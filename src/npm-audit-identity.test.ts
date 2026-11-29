import assert from "node:assert/strict";
import { it } from "node:test";
import {
  npmAuditIdentity,
  npmAuditInventoryDigest,
  npmAuditVersion,
  type NpmAuditIdentity,
} from "./npm-audit-identity.js";

it("normalizes exact npm versions and preserves prerelease and build identifiers", () => {
  assert.equal(npmAuditVersion("1.2.3"), "1.2.3");
  assert.equal(npmAuditVersion("v1.2.3-beta.2+build.5"), "1.2.3-beta.2+build.5");
  for (const version of [undefined, 1, "latest", "^1.2.3", "1.2", "01.2.3", "1.2.3-beta.02"]) {
    assert.equal(npmAuditVersion(version), undefined, String(version));
  }
});

it("accepts an alias location and keeps the underlying package name and exact version", () => {
  const nested = "packages/app/node_modules/alias";
  assert.deepEqual(npmAuditIdentity(nested, "@example/real", "v2.0.1"), [
    nested,
    "@example/real",
    "2.0.1",
  ]);
  assert.equal(npmAuditIdentity(nested, "name/extra", "2.0.1"), undefined);
  assert.equal(npmAuditIdentity(nested, ".../wrong", "2.0.1"), undefined);
  assert.equal(npmAuditIdentity(nested, "@example/real", "2.x"), undefined);
});

it("requires a canonical project-relative package location", () => {
  const paths = [
    undefined,
    "",
    "/node_modules/demo",
    "C:/node_modules/demo",
    "node_modules\\demo",
    "node_modules//demo",
    "./node_modules/demo",
    "packages/../node_modules/demo",
    "node_modules/%64emo",
  ];
  for (const path of paths) {
    assert.equal(npmAuditIdentity(path, "demo", "1.0.0"), undefined, String(path));
  }
});

it("binds the digest to each location, name, version and occurrence without relying on input order", () => {
  const first: NpmAuditIdentity = ["node_modules/demo", "demo", "1.0.0"];
  const second: NpmAuditIdentity = ["packages/app/node_modules/demo", "demo", "1.0.0"];
  const full = npmAuditInventoryDigest([first, second]);
  assert.equal(full, npmAuditInventoryDigest(Object.freeze([second, first])));
  assert.notEqual(full, npmAuditInventoryDigest([first]));
  assert.notEqual(full, npmAuditInventoryDigest([first, first]));
  assert.notEqual(full, npmAuditInventoryDigest([first, [second[0], "other", second[2]]]));
  assert.notEqual(full, npmAuditInventoryDigest([first, [second[0], second[1], "2.0.0"]]));
});
