import assert from "node:assert/strict";
import { it } from "node:test";

import {
  osvGoIdentityKey,
  readOsvGoModInventory,
  readOsvGoSumInventory,
  readOsvGoWorkInventory,
} from "./scan-osv-go-mod-inventory.js";

const alpha = "example.invalid/kit-go-alpha";
const beta = "example.invalid/kit-go-beta/v2";
const fork = "example.invalid/kit-go-fork/v2";
const legacyArchive = "example.invalid/kit-go-legacy-archive";
const legacyModOnly = "example.invalid/kit-go-legacy-mod-only";
const rootPath = "example.invalid/kit-go-root";
const root = "module " + rootPath;
const requirements = ["require (", alpha + " v1.1.0", beta + " v2.2.0 // indirect", ")"];
const alphaKey = '["example.invalid/kit-go-alpha","1.1.0"]';
const betaKey = '["example.invalid/kit-go-beta/v2","2.2.0"]';
const forkKey = '["example.invalid/kit-go-fork/v2","2.3.0"]';

function mod(...lines: string[]) {
  return readOsvGoModInventory(Buffer.from([root, "", ...lines, ""].join("\n")));
}

function sum(...lines: string[]) {
  return readOsvGoSumInventory(Buffer.from(lines.join("\r\n") + "\r\n"));
}

function expectGap(
  result: ReturnType<
    typeof readOsvGoModInventory | typeof readOsvGoSumInventory | typeof readOsvGoWorkInventory
  >,
  status: "malformed" | "partial" | "unsupported",
): void {
  assert("status" in result);
  assert.equal(result.status, status);
}

function inventory(
  keys: string[],
  stdlibVersion = "1.23.0",
  unsupportedResolution = false,
  requires = [alpha, beta],
) {
  return {
    modulePath: rootPath,
    requiredModulePaths: new Set(requires),
    keys: new Set(keys),
    includeGoSum: false,
    stdlibVersion,
    unsupportedResolution,
  };
}

it("matches the native modern direct and indirect inventory without the project module", () => {
  assert.deepEqual(mod("go 1.23.0", ...requirements), inventory([alphaKey, betaKey]));
  const text = [
    "// modern module",
    'module "example.invalid/root"',
    "go 1.23.0",
    'require "' + alpha + '" "v1.1.0" // comment',
    "require " + beta + " v2.2.0",
    "",
  ].join("\r\n");
  assert.deepEqual(readOsvGoModInventory(Buffer.from(text)), {
    ...inventory([alphaKey, betaKey]),
    modulePath: "example.invalid/root",
  });
});

it("uses case-preserving normalized Go module identities and accepts valid pseudo versions", () => {
  const path = "example.invalid/Module_Name";
  const pseudo = "0.0.0-20261124012345-acde1234abcd";
  const nested = "1.2.4-0.20261124012345-acde1234abcd";
  assert.equal(osvGoIdentityKey(path, pseudo), JSON.stringify([path, pseudo]));
  assert.equal(osvGoIdentityKey(path, nested), JSON.stringify([path, nested]));
  assert.equal(
    osvGoIdentityKey(path, "3.1.0+incompatible"),
    JSON.stringify([path, "3.1.0+incompatible"]),
  );
  assert.equal(osvGoIdentityKey("gopkg.in/yaml.v3", "3.0.1"), '["gopkg.in/yaml.v3","3.0.1"]');
  for (const [name, version] of [
    [path, "v1.0.0"],
    [path, "2.0.0"],
    [path, "1.0.0-01"],
    [path, "1.0.0+anything"],
    [beta, "1.0.0"],
    ["example.invalid/name/v01", "1.0.0"],
    ["example.invalid/../bad", "1.0.0"],
    ["https://example.invalid/name", "1.0.0"],
    ["unqualified", "1.0.0"],
  ]) {
    assert.equal(osvGoIdentityKey(name, version), undefined);
  }
});

it("binds remote replacement keys for matching exact or wildcard directives", () => {
  const destination = " => " + fork + " v2.3.0";
  for (const target of [beta, beta + " v2.2.0"]) {
    assert.deepEqual(
      mod("go 1.23.0", ...requirements, "replace " + target + destination),
      inventory([alphaKey, forkKey]),
    );
  }
  assert.deepEqual(
    mod("go 1.23.0", ...requirements, "replace (", beta + " v2.1.0" + destination, ")"),
    inventory([alphaKey, betaKey]),
  );
});

it("keeps unaffected modules while local and ambiguous active replacements remain unverified", () => {
  const directives = [
    ["replace " + beta + " v2.2.0 => ./local"],
    ["replace " + beta + ' => "./local with space"'],
    ["replace " + beta + " => " + fork + " v2.3.0", "replace " + beta + " v2.2.0 => ./local"],
    ["replace " + beta + " v2.2.0 => " + fork + " v2.3.0", "replace " + fork + " => ./local"],
  ];
  for (const variant of directives) {
    assert.deepEqual(
      mod("go 1.23.0", ...requirements, ...variant),
      inventory([alphaKey], "1.23.0", true),
    );
  }
});

it("retains the native row for an excluded required version while leaving resolution unverified", () => {
  assert.deepEqual(
    mod("go 1.23.0", ...requirements, "exclude (", beta + " v2.2.0", ")"),
    inventory([alphaKey, betaKey], "1.23.0", true),
  );
  assert.deepEqual(
    mod("go 1.23.0", ...requirements, "exclude " + beta + " v2.1.0"),
    inventory([alphaKey, betaKey]),
  );
});

it("selects the effective Go directive used by the native extractor for legacy sums", () => {
  assert.deepEqual(mod("go 1.16", "require " + alpha + " v1.1.0"), {
    modulePath: rootPath,
    requiredModulePaths: new Set([alpha]),
    keys: new Set([alphaKey]),
    includeGoSum: true,
    stdlibVersion: "1.16",
    unsupportedResolution: false,
  });
  assert.deepEqual(mod("go 1.17", ...requirements), inventory([alphaKey, betaKey], "1.17"));
  assert.deepEqual(
    mod("go 1.16", "toolchain go1.23.2-custom", ...requirements),
    inventory([alphaKey, betaKey], "1.23.2"),
  );
  assert.deepEqual(
    mod("go 1.23.0", "toolchain go1.24rc1", ...requirements),
    inventory([alphaKey, betaKey], "1.24rc1"),
  );
  assert.deepEqual(mod("go 1.23.0", "toolchain default", ...requirements), {
    modulePath: rootPath,
    requiredModulePaths: new Set([alpha, beta]),
    keys: new Set([alphaKey, betaKey]),
    includeGoSum: true,
    unsupportedResolution: true,
  });
  assert.deepEqual(mod(...requirements), {
    modulePath: rootPath,
    requiredModulePaths: new Set([alpha, beta]),
    keys: new Set([alphaKey, betaKey]),
    includeGoSum: false,
    unsupportedResolution: true,
  });
});

it("retains archive rows while excluding correctly shaped go.mod-only checksums", () => {
  const archiveHash = " h1:" + Buffer.alloc(32, 1).toString("base64");
  const modHash = " h1:" + Buffer.alloc(32, 2).toString("base64");
  const input = [
    alpha + " v1.1.0" + archiveHash,
    alpha + " v1.1.0/go.mod" + modHash,
    legacyArchive + " v1.4.0" + archiveHash,
    legacyArchive + " v1.4.0/go.mod" + modHash,
    legacyModOnly + " v1.5.0/go.mod" + modHash,
  ];
  assert.deepEqual(sum(...input), {
    keys: new Set([alphaKey, '["example.invalid/kit-go-legacy-archive","1.4.0"]']),
  });
  assert.deepEqual(sum(), { keys: new Set() });
});

it("reports malformed or conflicting sum rows without granting partial inventory as complete", () => {
  const entry = alpha + " v1.1.0";
  const first = " h1:" + Buffer.alloc(32, 1).toString("base64");
  const second = " h1:" + Buffer.alloc(32, 2).toString("base64");
  expectGap(sum(entry + first, entry + second), "malformed");
  expectGap(sum(entry + first, legacyModOnly + " v1.5.0/go.mod h1:invalid"), "malformed");
  expectGap(sum(entry + first, beta + " v1.1.0" + first), "malformed");
  expectGap(readOsvGoSumInventory(Buffer.from([0xff])), "malformed");
});

it("rejects incomplete or malformed go.mod declarations and unknown directives", () => {
  for (const lines of [
    ["go 1.23.0", "require (", alpha + " v1.1.0"],
    ["go 1.23.0", "require " + alpha],
    ["go 1.23.0", "require " + beta + " v1.1.0"],
    ["go 1.23.0", "replace " + alpha + " => " + fork],
    ["go 1.23.0", "module other.invalid/project"],
    ["go 1.23.0", "go 1.24.0"],
    ["go 1.23.0", 'require "unclosed'],
  ]) {
    expectGap(mod(...lines), "malformed");
  }
  expectGap(mod("go 1.23.0", "new-directive " + alpha), "unsupported");
  expectGap(readOsvGoModInventory(Buffer.from([0xff])), "malformed");
  expectGap(readOsvGoModInventory(Buffer.alloc(2 * 1024 * 1024 + 1)), "partial");
  assert.deepEqual(mod("go 1.23.0"), inventory([], "1.23.0", false, []));
});

it("reads quoted workspace use paths and flags a workspace-level replacement without resolving it", () => {
  const workspace = [
    "go 1.23.0",
    "toolchain go1.23.4",
    "godebug default=go1.23",
    "use (",
    "  ./main",
    '  "./peer with space" // local project',
    ")",
    "",
  ].join("\n");
  assert.deepEqual(readOsvGoWorkInventory(Buffer.from(workspace)), {
    uses: ["./main", "./peer with space"],
    hasOverrides: false,
  });
  assert.deepEqual(
    readOsvGoWorkInventory(
      Buffer.from(workspace + "replace " + beta + " => " + fork + " v2.3.0\n"),
    ),
    { uses: ["./main", "./peer with space"], hasOverrides: true },
  );
  expectGap(readOsvGoWorkInventory(Buffer.from("go 1.23.0\nuse (\n./main")), "malformed");
  expectGap(readOsvGoWorkInventory(Buffer.from('go 1.23.0\nuse ""')), "malformed");
  expectGap(
    readOsvGoWorkInventory(Buffer.from("go 1.23.0\nrequire " + alpha + " v1.1.0")),
    "unsupported",
  );
});
