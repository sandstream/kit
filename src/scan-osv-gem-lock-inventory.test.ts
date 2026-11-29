import assert from "node:assert/strict";
import { it } from "node:test";
import { readOsvGemLockInventory } from "./scan-osv-gem-lock-inventory.js";

function lock(specs: string[], dependencies: string[] = [], platforms = ["ruby"]): string {
  return [
    "GEM",
    "  remote: https://rubygems.org/",
    "  specs:",
    ...specs,
    "",
    "PLATFORMS",
    ...platforms.map((platform) => "  " + platform),
    "",
    "DEPENDENCIES",
    ...dependencies.map((dependency) => "  " + dependency),
    "",
    "BUNDLED WITH",
    "   2.5.22",
    "",
  ].join("\n");
}

function expectGap(input: string | Buffer, status: "malformed" | "unsupported" | "partial"): void {
  const bytes = typeof input === "string" ? Buffer.from(input) : input;
  const result = readOsvGemLockInventory(bytes);
  assert.equal("status" in result && result.status, status);
}

it("reads public Bundler specs and keeps exact versions independently of CRLF and metadata", () => {
  const text = lock(
    ["    fixture-ruby (1.2.3.pre.1)", "      rack (~> 3.1, >= 3.1.7)", "    rack (3.1.7)"],
    ["bundler (= 2.5.22)!", "fixture-ruby (>= 1.0)"],
  ).replace(
    "BUNDLED WITH",
    [
      "CHECKSUMS",
      "  fixture-ruby (1.2.3.pre.1) sha256=" + "a".repeat(64),
      "  rack (3.1.7)",
      "  bundler (2.5.22) sha256=" + "b".repeat(64),
      "",
      "RUBY VERSION",
      "   ruby 3.3.6p108",
      "",
      "BUNDLED WITH",
    ].join("\n"),
  );
  const expected = [
    { name: "fixture-ruby", version: "1.2.3.pre.1" },
    { name: "rack", version: "3.1.7" },
  ];
  assert.deepEqual(readOsvGemLockInventory(Buffer.from(text)), expected);
  const alternateIndent = text.replace("   2.5.22", "  2.5.22").replace("   ruby ", "  ruby ");
  assert.deepEqual(
    readOsvGemLockInventory(Buffer.from(alternateIndent.replaceAll("\n", "\r\n"))),
    expected,
  );
});

it("deduplicates declared platform variants only when name and base version agree", () => {
  const specs = [
    "    fixture-ruby (1.2.3-arm64-darwin)",
    "    fixture-ruby (1.2.3-x86_64-linux-gnu)",
    "    fixture-ruby (1.2.4-java)",
  ];
  const platforms = ["arm64-darwin", "x86_64-linux-gnu", "java"];
  const text = lock(specs, ["fixture-ruby"], platforms);
  assert.deepEqual(readOsvGemLockInventory(Buffer.from(text)), [
    { name: "fixture-ruby", version: "1.2.3" },
    { name: "fixture-ruby", version: "1.2.4" },
  ]);
  expectGap(lock([specs[0], specs[0]], ["fixture-ruby"], platforms), "malformed");
  expectGap(
    lock([specs[0], "    fixture-ruby (1.2.4-arm64-darwin)"], [], platforms),
    "unsupported",
  );
  expectGap(lock(specs, ["fixture-ruby"], platforms.slice(0, 2)), "unsupported");
});

it("distinguishes an explicit empty Bundler inventory from incomplete or malformed frames", () => {
  const empty = lock([]);
  assert.deepEqual(readOsvGemLockInventory(Buffer.from(empty)), []);
  for (const malformed of [
    "",
    empty.replace("  specs:\n", ""),
    empty.replace("PLATFORMS\n  ruby\n\n", ""),
    empty.replace("DEPENDENCIES\n\n", ""),
    empty.replace("BUNDLED WITH\n   2.5.22\n", ""),
    empty.replace("DEPENDENCIES\n", "DEPENDENCIES\n\nDEPENDENCIES\n"),
    lock(["    fixture-ruby"]),
    lock(["     fixture-ruby (1.2.3)"]),
    lock(["      fixture-ruby (>= 1.2.3)"]),
    lock(["    fixture-ruby (1.2.3)"], ["fixture-ruby", "fixture-ruby"]),
  ]) {
    expectGap(malformed, "malformed");
  }
  expectGap(lock([], ["fixture-ruby"]), "partial");
  expectGap(lock(["    fixture-ruby (1.2.3)", "      missing-child"], ["fixture-ruby"]), "partial");
});

it("defers private, local, plugin and Git source inventories", () => {
  const ordinary = lock(["    fixture-ruby (1.2.3)"], ["fixture-ruby"]);
  const source = (header: string, ...options: string[]) =>
    [header, ...options, "  specs:", "    local-fixture (1.0.0)", "", ordinary].join("\n");
  for (const input of [
    ordinary.replace("https://rubygems.org/", "https://gems.example.invalid/"),
    ordinary.replace("  specs:", "  remote: https://gems.example.invalid/\n  specs:"),
    ordinary.replace("  remote: https://rubygems.org/\n", ""),
    source("PATH", "  remote: fixture"),
    source("PLUGIN SOURCE", "  remote: https://gems.example.invalid/"),
    source(
      "GIT",
      "  remote: https://code.example.invalid/ruby.git",
      "  revision: " + "a".repeat(40),
    ),
  ]) {
    expectGap(input, "unsupported");
  }
});

it("rejects invalid UTF-8 and bounded-reader overflow before crediting coverage", () => {
  expectGap(Buffer.from([0xff]), "malformed");
  expectGap("\uFEFF" + lock([]), "malformed");
  expectGap(lock([]).replace("  ruby\n", "  ru\rby\n"), "malformed");
  expectGap(lock(["    " + "a".repeat(64 * 1024) + " (1.2.3)"]), "partial");
  expectGap(Buffer.alloc(8 * 1024 * 1024 + 1), "partial");
});
