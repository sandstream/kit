import { describe, it } from "node:test";
import assert from "node:assert";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkPinnedVersions } from "./check-security.js";
import { securityCheckToJson } from "./check-run.js";

// "pinned versions" used to answer `pass — all dependencies pinned` for a repo with no
// manifest, for an unparseable package.json, and for a requirements.txt of bare names:
// it only treated `>`, `~` and `!` as unpinned. Each case below passed before this file.

async function inRepo(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "kit-pinned-"));
  try {
    for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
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

it("retains physical Python requirement lines through JSON", async () => {
  const requirements = [
    "# first",
    "pinned==1.0 \\",
    "    --hash=sha256:1234",
    "fastapi",
    "",
    "  fastapi>=1.0 # note",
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

it("keeps Python locations and npm's reported manifest distinct in a mixed check", async () => {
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
      { status: "missing", reported: [{ file: "package.json", pattern: "unpinned-node-range" }] },
      {
        status: "located",
        locations: [{ file: "requirements.txt", line: 2, pattern: "unpinned-python-requirement" }],
      },
    ],
  );
});
