import assert from "node:assert/strict";
import { it } from "node:test";

import { osvCargoIdentityKey, readOsvCargoLockInventory } from "./scan-osv-cargo-lock-inventory.js";

const REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";
const SPARSE = "sparse+https://index.crates.io/";
const ALTERNATE = "registry+https://fixture.invalid/registry";
const GIT = "git+https://fixture.invalid/repo?branch=main#" + "a".repeat(40);

function packageRow(
  name: string,
  version: string,
  source?: string,
  dependencies?: string[],
): string {
  const fields = [
    "[[package]]",
    "name = " + JSON.stringify(name),
    "version = " + JSON.stringify(version),
  ];
  if (source) fields.push("source = " + JSON.stringify(source));
  if (dependencies) fields.push("dependencies = " + JSON.stringify(dependencies));
  return fields.join("\n") + "\n";
}

function inventory(rows: string[], format = 3) {
  return readOsvCargoLockInventory(Buffer.from("version = " + format + "\n\n" + rows.join("\n")));
}

function expectGap(
  state: ReturnType<typeof readOsvCargoLockInventory>,
  expectedStatus: "malformed" | "unsupported" | "partial",
): void {
  assert("status" in state);
  assert.equal(state.status, expectedStatus);
}

it("separates canonical registry and optional local identities for Cargo v3 and v4", () => {
  const rows = [
    packageRow("Foo-bar", "1.0.0", REGISTRY, ["transitive"]),
    packageRow("transitive", "2.0.0-rc.1+label", SPARSE),
    packageRow("workspace_\u00c5", "0.1.0", undefined, ["Foo-bar"]),
  ];
  for (const format of [3, 4]) {
    assert.deepEqual(inventory(rows, format), {
      registryKeys: new Set(['["Foo-bar","1.0.0"]', '["transitive","2.0.0-rc.1+label"]']),
      localKeys: new Set(['["workspace_\u00c5","0.1.0"]']),
      hasUnsupportedSources: false,
    });
  }
});

it("keeps known registry rows alongside well-formed unsupported source identities", () => {
  const alternateSparse = "sparse+https://fixture.invalid/registry/";
  const differentHostCase = "registry+https://GitHub.com/rust-lang/crates.io-index";
  const rows = [
    packageRow("maintained", "1.0.0", REGISTRY),
    packageRow("alt-package", "2.0.0", ALTERNATE),
    packageRow("pinned-git", "3.0.0", GIT),
    packageRow("alt-sparse", "4.0.0", alternateSparse),
    packageRow("different-spelling", "5.0.0", differentHostCase),
  ];
  assert.deepEqual(inventory(rows), {
    registryKeys: new Set(['["maintained","1.0.0"]']),
    localKeys: new Set(),
    hasUnsupportedSources: true,
  });
});

it("refuses duplicate rows and a tuple whose source could not be distinguished", () => {
  const original = packageRow("Foo", "1.0.0", REGISTRY);
  expectGap(inventory([original, original]), "malformed");
  for (const source of [undefined, SPARSE, ALTERNATE, GIT]) {
    expectGap(inventory([original, packageRow("Foo", "1.0.0", source)]), "partial");
  }
});

it("does not infer two package versions from a single ambiguous or omitted dependency row", () => {
  const one = packageRow("crate", "1.0.0", REGISTRY);
  const two = packageRow("crate", "2.0.0", REGISTRY);
  const qualified = "crate 1.0.0 (" + ALTERNATE + ")";
  for (const dependency of ["crate", "absent", "crate 3.0.0", qualified]) {
    const root = packageRow("root", "1.0.0", undefined, [dependency]);
    expectGap(inventory([root, one, two]), "partial");
  }
  const references = ["crate 1.0.0 (" + REGISTRY + ")", "crate 2.0.0"];
  const root = packageRow("root", "1.0.0", undefined, references);
  assert.deepEqual(inventory([root, one, two]), {
    registryKeys: new Set(['["crate","1.0.0"]', '["crate","2.0.0"]']),
    localKeys: new Set(['["root","1.0.0"]']),
    hasUnsupportedSources: false,
  });
});

it("accepts empty modern inventories and declines unsupported explicit versions or layouts", () => {
  const empty = { registryKeys: new Set(), localKeys: new Set(), hasUnsupportedSources: false };
  assert.deepEqual(inventory([], 4), empty);
  assert.deepEqual(inventory(["package = []"]), empty);
  for (const format of [1, 2, 5]) expectGap(inventory([], format), "unsupported");
  expectGap(inventory(["[metadata]\nunchecked = true"]), "malformed");
  expectGap(inventory(["packages = []"]), "unsupported");
});

it("excludes declared unused patches from both active identities and dependency resolution", () => {
  const registry = packageRow("active", "1.0.0", REGISTRY);
  const unused = packageRow("unused", "2.0.0", ALTERNATE).replace(
    "[[package]]",
    "[[patch.unused]]",
  );
  const metadata = '[metadata]\nfixture = "unused patch marker"';
  assert.deepEqual(inventory([registry, unused, metadata]), {
    registryKeys: new Set(['["active","1.0.0"]']),
    localKeys: new Set(),
    hasUnsupportedSources: false,
  });
  const root = packageRow("root", "1.0.0", undefined, ["unused"]);
  expectGap(inventory([registry, root, unused]), "partial");
  expectGap(inventory([registry, '[[patch.unused]]\nname = "without-version"']), "malformed");
  expectGap(inventory([registry + 'replace = "replacement 1.0.0"']), "unsupported");
});

it("reads observed unversioned Cargo layouts with separate or inline local roots", () => {
  const crate = packageRow("crate", "1.0.0", REGISTRY);
  const sibling = packageRow("sibling", "2.0.0", REGISTRY);
  const root = packageRow("root", "1.0.0", undefined, ["crate", "sibling"]);
  const qualifiers = ["crate 1.0.0 (" + REGISTRY + ")", "sibling 2.0.0 (" + REGISTRY + ")"];
  const separate = packageRow("root", "1.0.0", undefined, qualifiers).replace(
    "[[package]]",
    "[root]",
  );
  const metadata =
    "[metadata]\n" +
    qualifiers
      .map((entry) => JSON.stringify("checksum " + entry) + " = " + JSON.stringify("b".repeat(64)))
      .join("\n");
  const inlineChecksum = 'checksum = "' + "b".repeat(64) + '"\n';
  for (const legacy of [
    separate + crate + sibling + metadata,
    crate + inlineChecksum + sibling + inlineChecksum + root,
  ]) {
    assert.deepEqual(readOsvCargoLockInventory(Buffer.from(legacy)), {
      registryKeys: new Set(['["crate","1.0.0"]', '["sibling","2.0.0"]']),
      localKeys: new Set(['["root","1.0.0"]']),
      hasUnsupportedSources: false,
    });
  }
  expectGap(readOsvCargoLockInventory(Buffer.from(separate + crate + metadata)), "partial");
  expectGap(readOsvCargoLockInventory(Buffer.from(root + metadata)), "partial");
  expectGap(readOsvCargoLockInventory(Buffer.from(metadata)), "malformed");
  expectGap(readOsvCargoLockInventory(Buffer.from(separate + root + crate + sibling)), "malformed");
  expectGap(inventory([separate, crate, sibling]), "malformed");
});

it("distinguishes bad Cargo records from empty and unsupported inventories", () => {
  const checksum = "b".repeat(64);
  for (const rows of [
    ["package = 3"],
    ["[[package]]\nversion = '0.1.0'"],
    [packageRow("1external", "0.1.0", REGISTRY)],
    [packageRow("unicodé", "0.1.0", REGISTRY)],
    [packageRow("crate", "0.1.0", "registry+not-a-url")],
    [packageRow("crate", "0.1.0", "registry+https://fixture.invalid/%wrong")],
    [packageRow("crate", "0.1.0", REGISTRY) + 'checksum = "invalid"'],
    [packageRow("crate", "0.1.0") + 'checksum = "' + checksum + '"'],
    [packageRow("crate", "0.1.0") + "dependencies = [7]"],
    [packageRow("crate", "0.1.0") + 'name = "duplicate-field"'],
  ]) {
    expectGap(inventory(rows), "malformed");
  }
  expectGap(readOsvCargoLockInventory(Buffer.from("version = '4'")), "malformed");
  expectGap(readOsvCargoLockInventory(Buffer.from("version = 4.0")), "malformed");
  expectGap(readOsvCargoLockInventory(Buffer.from([0xff, 0xfe])), "malformed");
  expectGap(readOsvCargoLockInventory(Buffer.alloc(8 * 1024 * 1024 + 1)), "partial");
});

it("uses exact bounded case-sensitive Cargo and SemVer keys", () => {
  assert.equal(
    osvCargoIdentityKey("Crate-Name", "1.0.0-beta.2+build.004"),
    '["Crate-Name","1.0.0-beta.2+build.004"]',
  );
  assert.notEqual(
    osvCargoIdentityKey("crate-name", "1.0.0"),
    osvCargoIdentityKey("Crate-Name", "1.0.0"),
  );
  for (const version of [
    "v1.0.0",
    "1.0",
    "01.0.0",
    "1.0.0-01",
    "1.0.0-rc..1",
    "1.0.0+",
    "1.0.0 ",
    "1.0.0\n",
    "18446744073709551616.0.0",
    "1.0.0+" + "a".repeat(128),
  ]) {
    assert.equal(osvCargoIdentityKey("crate", version), undefined);
  }
  for (const name of ["", "crate name", "crate/name", "crate\n", "a".repeat(129)]) {
    assert.equal(osvCargoIdentityKey(name, "1.0.0"), undefined);
  }
});
