import { describe, it } from "node:test";
import assert from "node:assert";
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkPinnedVersions } from "./check-security.js";
import { securityCheckToJson } from "./check-run.js";
import { fixture as npmLockFixture } from "./incoming-trust/npm-lock.test-support.js";
import { commit, git, repo, write } from "./post-pull-audit.test-support.js";

// "pinned versions" used to answer `pass — all dependencies pinned` for a repo with no
// manifest, for an unparseable package.json, and for a requirements.txt of bare names:
// it only treated `>`, `~` and `!` as unpinned. Each case below passed before this file.

async function inRepo(files: Record<string, string | Uint8Array>) {
  const dir = mkdtempSync(join(tmpdir(), "kit-pinned-"));
  try {
    for (const [name, body] of Object.entries(files)) {
      const file = join(dir, name);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, body);
    }
    return await checkPinnedVersions(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("checkPinnedVersions", () => {
  it("skips, never passes, when there is no manifest to read", async () => {
    const r = await inRepo({});
    assert.strictEqual(r.status, "skip");
    assert.match(r.detail, /no package\.json or requirements\.txt/);
  });

  it("warns when package.json cannot be parsed", async () => {
    const r = await inRepo({ "package.json": '{"dependencies": {"left-pad": "*"},}' });
    assert.strictEqual(r.status, "warn");
    assert.match(r.detail, /could not be parsed/);
  });

  it("warns for duplicate JSON keys even when the effective npm version is exact", async () => {
    const row = securityCheckToJson(
      await inRepo({ "package.json": '{"dependencies":{"alpha":"1.0.0","\\u0061lpha":"1.0.0"}}' }),
    );
    assert.equal(row.status, "warn");
    assert.equal(row.detail, "package.json contains duplicate JSON keys");
    assert.equal(row.scanIncomplete, true);
    assert.equal(row.findingSources, undefined);
  });

  it("warns on a requirements.txt of bare names", async () => {
    const r = await inRepo({ "requirements.txt": "fastapi\nuvicorn\n" });
    assert.strictEqual(r.status, "warn");
    assert.strictEqual(r.detail, "2 unpinned dependencies");
  });

  it("names the manifests it read when everything is pinned", async () => {
    const r = await inRepo({
      "package.json": JSON.stringify({ dependencies: { a: "1.2.3" } }),
      "requirements.txt": "fastapi==0.115.0\n",
    });
    assert.strictEqual(r.status, "pass");
    assert.strictEqual(r.detail, "all dependencies pinned (package.json, requirements.txt)");
  });
});

it("reports unreadable or malformed Python input and preserves known npm pin findings", async () => {
  const file = "requirements.txt";
  const invalid = Buffer.concat([
    Buffer.from("fixture-python==1.2.3\n# fixture "),
    Buffer.of(0xc3, 0x28),
  ]);
  const absentNpmCases = [
    { name: file, body: invalid, status: "malformed" },
    { name: file + "/fixture", body: "", status: "unavailable" },
  ];
  for (const { name, body, status } of absentNpmCases) {
    const row = securityCheckToJson(await inRepo({ [name]: body }));
    assert.equal(row.status, "warn");
    assert.equal(row.evidenceStatus, status);
    assert.equal(row.didNotRun, true);
    assert.equal(row.scanIncomplete, true);
    assert.match(row.detail, /requirements\.txt/);
    assert.equal(row.findingSources, undefined);
  }

  const manifest = JSON.stringify({ dependencies: { alpha: "^1.2.0" } }, null, 2);
  const row = securityCheckToJson(
    await inRepo({ "package.json": manifest, [file + "/fixture"]: "" }),
  );
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.hasFindings, true);
  assert.match(row.detail, /1 unpinned dependencies.*requirements\.txt/);
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [
      {
        status: "located",
        locations: [{ file: "package.json", line: 3, pattern: "unpinned-node-range" }],
      },
    ],
  );
});

describe("pinned versions with an invalid npm manifest", () => {
  for (const [label, manifest] of [
    ["null root", "null"],
    ["array root", "[]"],
    ["array dependency map", '{"dependencies":["1.0.0"]}'],
    ["numeric dependency spec", '{"dependencies":{"alpha":123}}'],
    ["non-map development dependencies", '{"devDependencies":"fixture-marker"}'],
  ] as const) {
    it(`warns for a ${label} without echoing input`, async () => {
      const result = await inRepo({ "package.json": manifest });
      assert.equal(result.status, "warn");
      assert.equal(
        result.detail,
        "package.json could not be parsed safely. Its pins were not checked",
      );
    });
  }

  const badUtf8 = Buffer.concat([
    Buffer.from('{"dependencies":{"alpha":"1.0.0"},"description":"'),
    Buffer.of(0xff),
    Buffer.from('"}'),
  ]);

  for (const [label, file, content, verb] of [
    ["invalid UTF-8", "package.json", badUtf8, "parsed"],
    ["malformed shape", "package.json", '{"dependencies":null}', "parsed"],
    ["non-regular manifest", "package.json/fixture", "", "read"],
  ] as const) {
    it(`keeps Python findings alongside ${label}`, async () => {
      const row = securityCheckToJson(
        await inRepo({ [file]: content, "requirements.txt": "# comment\nfastapi\n" }),
      );
      assert.equal(row.status, "warn");
      assert.equal(
        row.detail,
        `1 unpinned dependencies (package.json could not be ${verb} safely. Its pins were not checked)`,
      );
      assert.deepStrictEqual(
        row.findingSources?.map(({ evidence }) => evidence),
        [
          {
            status: "located",
            locations: [
              { file: "requirements.txt", line: 2, pattern: "unpinned-python-requirement" },
            ],
          },
        ],
      );
    });
  }
});

it("retains physical Python requirement lines through JSON", async () => {
  const requirements = [
    "# first",
    "pinned==1.0 \\",
    "    --hash=sha256:1234",
    "fastapi",
    "",
    "  uvicorn>=1.0 # note",
  ].join("\r\n");
  const row = securityCheckToJson(await inRepo({ "requirements.txt": requirements }));
  assert.strictEqual(row.detail, "2 unpinned dependencies");
  assert.strictEqual(row.scanIncomplete, undefined);
  assert.deepStrictEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [4, 6].map((line) => ({
      status: "located",
      locations: [{ file: "requirements.txt", line, pattern: "unpinned-python-requirement" }],
    })),
  );
});

it("keeps Python and npm source lines distinct in a mixed check", async () => {
  const row = securityCheckToJson(
    await inRepo({
      "package.json": JSON.stringify({ dependencies: { a: "^1.2.3" } }),
      "requirements.txt": "# comment\nfastapi\n",
    }),
  );
  assert.strictEqual(row.detail, "2 unpinned dependencies");
  assert.strictEqual(row.scanIncomplete, undefined);
  assert.deepStrictEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [
      {
        status: "located",
        locations: [{ file: "package.json", line: 1, pattern: "unpinned-node-range" }],
      },
      {
        status: "located",
        locations: [{ file: "requirements.txt", line: 2, pattern: "unpinned-python-requirement" }],
      },
    ],
  );
});

it("locates only effective npm ranges, including duplicates in different dependency maps", async () => {
  const manifest = [
    "{",
    '  "dependencies": {"discarded": "*"},',
    '  "example": {"dependencies": {"b": "*"}},',
    '  "\\u0064ependencies": {',
    '    "a": "^1",',
    '    "\\u0061": "1.2.3",',
    '    "b": "~1.0",',
    '    "\\u0063": "*",',
    '    "local": "file:../lib",',
    '    "@repo/local": "*"',
    "  },",
    '  "devDependencies": {',
    '    "a": "2.x"',
    "  },",
    '  "workspaces": ["packages/*"]',
    "}",
  ].join("\r\n");
  const row = securityCheckToJson(
    await inRepo({
      "package.json": manifest,
      "packages/local/package.json": '{"name":"@repo/local"}',
    }),
  );
  assert.strictEqual(row.status, "warn");
  assert.strictEqual(
    row.detail,
    "3 unpinned dependencies (package.json contains duplicate JSON keys)",
  );
  assert.strictEqual(row.scanIncomplete, true);
  assert.deepStrictEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [7, 8, 13].map((line) => ({
      status: "located",
      locations: [{ file: "package.json", line, pattern: "unpinned-node-range" }],
    })),
  );
});

function writeNpm(dir: string) {
  const f = npmLockFixture();
  write(dir, "package.json", JSON.stringify(f.manifest));
  write(dir, "package-lock.json", JSON.stringify(f.lock));
  return f;
}

async function expectUncoveredRange(dir: string): Promise<void> {
  const row = securityCheckToJson(await checkPinnedVersions(dir));
  assert.equal(row.status, "warn");
  assert.match(row.detail, /^1 unpinned dependencies\b/);
  assert.deepStrictEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [
      {
        status: "located",
        locations: [{ file: "package.json", line: 1, pattern: "unpinned-node-range" }],
      },
    ],
  );
}

describe("pinned versions with npm lockfile evidence", () => {
  it("reports exact recorded versions from a real commit and keeps Python warnings distinct", async (t) => {
    const dir = repo(t);
    writeNpm(dir);
    commit(dir);
    const row = await checkPinnedVersions(dir);
    assert.equal(row.status, "pass");
    assert.equal(
      row.detail,
      "all dependencies pinned (package.json: committed package-lock.json records exact versions for 1 range)",
    );
    assert.equal(row.findingSources, undefined);
    write(dir, "requirements.txt", "# comment\nfastapi\n");
    const mixed = securityCheckToJson(await checkPinnedVersions(dir));
    assert.equal(mixed.status, "warn");
    assert.equal(mixed.detail, "1 unpinned dependencies");
    assert.deepStrictEqual(
      mixed.findingSources?.map(({ evidence }) => evidence),
      [
        {
          status: "located",
          locations: [
            { file: "requirements.txt", line: 2, pattern: "unpinned-python-requirement" },
          ],
        },
      ],
    );
  });

  it("keeps source evidence for untracked and staged-only lockfiles", async (t) => {
    const dir = repo(t);
    const f = npmLockFixture();
    write(dir, "package.json", JSON.stringify(f.manifest));
    commit(dir);
    write(dir, "package-lock.json", JSON.stringify(f.lock));
    await expectUncoveredRange(dir);
    git(dir, "add", "--", "package-lock.json");
    await expectUncoveredRange(dir);
  });

  it("keeps source evidence for a committed malformed lock or absent resolved slot", async (t) => {
    const dir = repo(t);
    const f = writeNpm(dir);
    delete f.lock.packages["node_modules/alpha"];
    write(dir, "package-lock.json", JSON.stringify(f.lock));
    commit(dir);
    await expectUncoveredRange(dir);
    write(dir, "package-lock.json", '{"packages":');
    commit(dir);
    await expectUncoveredRange(dir);
  });
});

describe("pinned versions with changed working inputs", () => {
  it("refuses a valid but replaced working lock and a manifest with different bytes", async (t) => {
    const dir = repo(t);
    const f = writeNpm(dir);
    commit(dir);
    renameSync(join(dir, "package-lock.json"), join(dir, "kept-lock.json"));
    write(dir, "package-lock.json", JSON.stringify(f.lock, null, 2));
    await expectUncoveredRange(dir);
    write(dir, "package-lock.json", JSON.stringify(f.lock));
    write(dir, "package.json", JSON.stringify(f.manifest) + "\n");
    await expectUncoveredRange(dir);
  });

  it("keeps strict pins as an independent declaration policy", async (t) => {
    const dir = repo(t);
    writeNpm(dir);
    write(dir, ".kit.toml", "version = 1\n[scan]\nstrict_pins = true\n");
    commit(dir);
    await expectUncoveredRange(dir);
  });
});
