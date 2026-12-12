import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createECDH, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { checkEnvGitignored, gateStatus, type SecurityCheckResult } from "./check-security.js";
import type { IgnoreCheckResult } from "./check-gitignore.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const protectedReport: IgnoreCheckResult = {
  exists: false,
  presentPatterns: [".env", ".env.local", ".env.*.local", ".env.keys"],
  missingRulePatterns: [],
  missingPatterns: [],
  trackedFiles: [],
  unignoredFiles: [],
};

it("keeps the verdict in Kit and passes the governed directory to the inspector", async () => {
  const result = await checkEnvGitignored("governed", async (root) => {
    assert.equal(root, "governed");
    return protectedReport;
  });
  assert.equal(result.name, ".env gitignored");
  assert.equal(gateStatus(result), "pass");
});

it("fails when the required inspector is unavailable", async () => {
  const result = await checkEnvGitignored("governed", null);
  assert.equal(result.didNotRun, true);
  assert.equal(gateStatus(result, { lenient: true }), "fail");
});

it("reports a failed inspection and blocks the default gate", async () => {
  const result = await checkEnvGitignored("governed", async () => {
    throw new Error("inspection failed");
  });
  assert.equal(result.didNotRun, true);
  assert.equal(result.detail, "inspection failed");
  assert.equal(gateStatus(result), "fail");
});

it("refuses absent, incomplete or contradictory reports", async () => {
  for (const report of [
    null,
    { ...protectedReport, presentPatterns: [] },
    { ...protectedReport, missingRulePatterns: [".env"] },
    { ...protectedReport, trackedFiles: [".env"] },
    { ...protectedReport, unignoredFiles: [".env.keys"] },
  ]) {
    const result = await checkEnvGitignored("governed", async () => report);
    assert.equal(result.didNotRun, true);
    assert.equal(gateStatus(result, { lenient: true }), "fail");
  }
});

const missingAll = [
  { pattern: ".env", reason: "default dotenv file" },
  { pattern: ".env.keys", reason: "dotenvx private keys (decrypt every encrypted .env)" },
];

it("warns, not fails, on missing ignore rules when no dotenv secret file exists", async () => {
  const result = await checkEnvGitignored("governed", async () => ({
    ...protectedReport,
    presentPatterns: [],
    missingPatterns: missingAll,
    envFiles: [],
  }));
  assert.equal(result.status, "warn");
  assert.equal(result.didNotRun, undefined);
  assert.equal(gateStatus(result), "warn");
  assert.match(result.detail, /no dotenv secret file/);
  assert.match(result.detail, /default dotenv file/);
});

it("fails at high severity when a dotenv secret file exists and a rule is missing", async () => {
  const result = await checkEnvGitignored("governed", async () => ({
    ...protectedReport,
    presentPatterns: [".env", ".env.local", ".env.*.local"],
    missingPatterns: [missingAll[1]],
    envFiles: [".env"],
  }));
  assert.equal(result.status, "fail");
  assert.equal(result.severity, "high");
  assert.match(result.detail, /dotenv secret file exists/);
  assert.match(result.detail, /dotenvx private keys/);
});

it("fails when the inspector does not say whether a dotenv file exists", async () => {
  const result = await checkEnvGitignored("governed", async () => ({
    ...protectedReport,
    presentPatterns: [],
    missingPatterns: missingAll,
  }));
  assert.equal(result.status, "fail");
  assert.equal(result.severity, "high");
});

/** The `.env gitignored` verdict for a fresh repository with these files, ignore rules and tracked paths. */
async function verdict(
  files: Record<string, string>,
  ignore: string,
  track: string[] = [],
): Promise<SecurityCheckResult> {
  const dir = mkdtempSync(join(tmpdir(), "kit-env-presence-"));
  try {
    execFileSync("git", ["init", "-q", dir]);
    writeFileSync(join(dir, ".gitignore"), ignore);
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, name)), { recursive: true });
      writeFileSync(join(dir, name), text);
    }
    if (track.length > 0) execFileSync("git", ["add", "-f", "--", ...track], { cwd: dir });
    return await checkEnvGitignored(dir);
  } finally {
    rmTemp(dir);
  }
}

describe("dotenv file presence decides fail or warn in a real Git repository", () => {
  it("warns in a repository with no env file at all", async () => {
    const result = await verdict({ "README.md": "x\n" }, "# none\n");
    assert.equal(result.status, "warn");
    assert.match(result.detail, /no dotenv secret file/);
  });

  it("warns when only templates exist (.env.example, .env.sample, .env.template)", async () => {
    const result = await verdict(
      { ".env.example": "A=\n", "app/.env.sample": "A=\n", ".env.template": "A=\n" },
      "# none\n",
      [".env.example"],
    );
    assert.equal(result.status, "warn");
  });

  it("fails when an untracked .env is not ignored", async () => {
    const result = await verdict({ ".env": "A=1\n" }, "# none\n");
    assert.equal(result.status, "fail");
    assert.equal(result.severity, "high");
    assert.match(result.detail, /dotenv secret file exists/);
  });

  it("fails when an ignored .env exists and another rule is missing", async () => {
    const result = await verdict({ ".env": "A=1\n" }, ".env\n");
    assert.equal(result.status, "fail");
    assert.match(result.detail, /dotenv secret file exists/);
  });

  it("fails when a tracked nested .env.development exists", async () => {
    const result = await verdict({ "apps/web/.env.development": "A=1\n" }, ".env*\n", [
      "apps/web/.env.development",
    ]);
    assert.equal(result.status, "fail");
  });

  it("fails when a direnv .envrc exists", async () => {
    const result = await verdict({ ".envrc": "export A=1\n" }, "# none\n");
    assert.equal(result.status, "fail");
  });
});

describe("a committed dotenvx .env is named, and warns only when every value is encrypted", () => {
  // A dotenvx-encrypted .env, hand-written from dotenvx's README (shape only, made at run time).
  const dotenvx = (...extra: string[]) =>
    [
      "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/",
      `DOTENV_PUBLIC_KEY="${createECDH("secp256k1").generateKeys("hex", "compressed")}"`,
      `API_TOKEN="encrypted:${randomBytes(90).toString("base64")}"`,
      `export DB_URL=encrypted:${randomBytes(90).toString("base64")}`,
      ...extra,
    ].join("\n");
  const DOTENVX_IGNORE = ".env.local\n.env.*.local\n.env.keys\n";
  const SAYS =
    /\.env is encrypted with dotenvx \(ECIES on secp256k1\): committing it exposes the ciphertext to harvest-now-decrypt-later, and the private key must never be committed/;

  it("warns, naming dotenvx and its curve, on a committed .env whose every value is encrypted", async () => {
    const result = await verdict({ ".env": dotenvx("EMPTY=") }, DOTENVX_IGNORE, [".env"]);
    assert.equal(result.status, "warn");
    assert.equal(result.severity, "medium");
    assert.match(result.detail, SAYS);
    assert.match(result.detail, /so this warns instead of failing$/);
    assert.deepEqual(result.files, [".env"]);
    assert.match(result.suggestion ?? "", /DOTENV_PRIVATE_KEY/);
  });

  it("keeps the fail, saying why, on a plaintext value, a tracked private key or another gap", async () => {
    const key = `DOTENV_PRIVATE_KEY="${randomBytes(32).toString("hex")}"\n`;
    for (const [files, ignore, track, why] of [
      [
        { ".env": dotenvx("PORT=3000") },
        DOTENVX_IGNORE,
        [".env"],
        /\.env has 1 value\(s\) not encrypted/,
      ],
      [
        { ".env": dotenvx(), "ci/deploy.sh": key },
        DOTENVX_IGNORE,
        [".env", "ci/deploy.sh"],
        /ci\/deploy\.sh holds a DOTENV_PRIVATE_KEY/,
      ],
      [
        { ".env": dotenvx() },
        ".env.local\n.env.*.local\n",
        [".env"],
        /"\.env\.keys": dotenvx private keys/,
      ],
    ] as const) {
      const result = await verdict(files, ignore, [...track]);
      assert.equal(result.status, "fail");
      assert.equal(result.severity, "high");
      assert.match(result.detail, SAYS);
      assert.match(result.detail, /; still a failure: /);
      assert.match(result.detail, why);
    }
  });
});
