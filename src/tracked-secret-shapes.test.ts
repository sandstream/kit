/**
 * The `secrets scan` fallback without TruffleHog, measured in kit-research#230: an unquoted
 * `OPENAI_API_KEY=sk-proj-…` in a committed AGENTS.md and a Stripe key in a committed dist bundle
 * both passed as "Git grep found no matches", while `kit security scan-staged` blocked them.
 * All keys below are synthetic.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { crc32 } from "node:zlib";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { checkSecretsInCode } from "./check-security.js";
import { redactSecrets } from "./utils/redactSecrets.js";
import { providerSecretLabels, scanTrackedProviderSecrets } from "./tracked-secret-shapes.js";
import { GITLEAKS_MAX_BYTES } from "./gitleaks-rules.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const OPENAI = "sk-proj-FAKE0not0a0real0key0000NOTREAL0000KEY00";
const STRIPE = "sk_test_0000FAKE0000NOTREAL0000KEY00";
/** Joined at run time so GitHub push protection does not read the fakes below as tokens. */
const SLACK_BOT = ["xox", "b"].join("");

function repo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-tracked-shapes-"));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), body);
  }
  execFileSync("git", ["init", "-q"], { cwd: dir });
  execFileSync("git", ["add", "."], { cwd: dir });
  return dir;
}

/** A PATH with Git and without TruffleHog, so the fallback runs on every platform. */
function pathWithoutTrufflehog(): string {
  const finder = process.platform === "win32" ? "where" : "which";
  const git = execFileSync(finder, ["git"], { encoding: "utf8" }).trim().split(/\r?\n/)[0];
  return process.platform === "win32" ? dirname(git) : "/usr/bin:/bin";
}

async function fallbackScan(dir: string) {
  const previous = process.env.PATH;
  process.env.PATH = pathWithoutTrufflehog();
  try {
    return await checkSecretsInCode(dir);
  } finally {
    process.env.PATH = previous;
  }
}

describe("providerSecretLabels", () => {
  it("finds unquoted provider keys the grep fallback's assignment pattern misses", () => {
    const text = `OPENAI_API_KEY=${OPENAI}\nSTRIPE_SECRET_KEY=${STRIPE}\n`;
    assert.deepEqual(providerSecretLabels(text), ["ai-api-key", "stripe-key"]);
  });

  it("leaves generic and public-by-design shapes to the grep", () => {
    const publishable = "pk_live_0000FAKE0000NOTREAL0000KEY00";
    const firebase = "AIzaSyFAKE0000000000000000000000000000";
    const generic = 'password = "correct-horse-battery-staple-0000"';
    assert.deepEqual(providerSecretLabels(`${publishable}\n${firebase}\n${generic}\n`), []);
  });

  it("skips a placeholder whose tail is one repeated character", () => {
    assert.deepEqual(providerSecretLabels("sk_test_AAAAAAAAAAAAAAAAAAAA"), []);
  });
});

/** kit-research `docs/research/vigil-soc-vs-kit.md` (E1): both rows were false positives. */
describe("providerSecretLabels on documented examples and placeholders", () => {
  it("skips AWS's documented example keys and Slack placeholder words", () => {
    const text = [
      'const sample = "AKIAIOSFODNN7EXAMPLE";',
      "AWS_ACCESS_KEY_ID=ASIAI44QH8DHBEXAMPLE",
      "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      "placeholder: 'xoxb-your-bot-token'",
      "SLACK_APP_TOKEN=xapp-replace-with-app-token",
    ].join("\n");
    assert.deepEqual(providerSecretLabels(text), []);
  });

  it("still finds real-shaped keys, near misses of the examples included", () => {
    const cases: Array<[string, string]> = [
      ["AKIA2E0A8F3B244C9986", "aws-access-key"],
      ["AKIAIOSFODNN8EXAMPLE", "aws-access-key"],
      ["aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEz", "aws-secret-key"],
      [`${SLACK_BOT}-1234567890-1234567890-AbCdEfGhIjKlMnOpQrStUvWx`, "slack-token"],
      [`${SLACK_BOT}-1234567890-1234567890-yourAbCdEfGhIjKlMnOpQrSt`, "slack-token"],
      ["xoxp-abcdefghijklmnop", "slack-token"],
      ["xapp-1-A0123456789-1234567890-abcdef0123456789", "slack-app-token"],
    ];
    for (const [text, label] of cases) assert.deepEqual(providerSecretLabels(text), [label], text);
  });

  it("keeps the word rule to Slack: other providers' random keys can spell a word", () => {
    assert.deepEqual(providerSecretLabels("sk_test_yourFAKE0000NOTREAL0000KEY"), ["stripe-key"]);
  });
});

/**
 * kit-research `kit-compatibility-top-repos.md`, Re-run 2026-12-04: `resend-key` matched ordinary
 * source code in 11 of 197 repos, such as the `re_` functions of a vendored GNU regex. A Resend key
 * is `re_`, 8 base58 characters, `_` and 24 base58 characters (TruffleHog's Resend detector).
 */
describe("providerSecretLabels on the Resend key shape", () => {
  const RESEND = ["re", "FAKE1234", "NotReaLKeyForTests234567"].join("_");

  it("does not read snake_case identifiers that start with re_ as Resend keys", () => {
    const code = [
      "static reg_errcode_t re_compile_fastmap_iter (regex_t *bufp);",
      "dfastate = re_acquire_state_context (&err, dfa, &nodes, context);",
      "def re_compile_internal_free_return(pattern_buffer):",
    ].join("\n");
    assert.deepEqual(providerSecretLabels(code), []);
  });

  it("still finds a key of Resend's shape", () => {
    assert.deepEqual(providerSecretLabels(`const key = "${RESEND}";`), ["resend-key"]);
    assert.deepEqual(providerSecretLabels(`RESEND_API_KEY=${RESEND}`), ["resend-key"]);
  });
});

describe("scanTrackedProviderSecrets and the secrets scan row", () => {
  it("lists tracked files with provider keys, and not test files or untracked ones", async () => {
    const dir = repo({
      "AGENTS.md": `# Notes\n\nOPENAI_API_KEY=${OPENAI}\n`,
      "dist/assets/index-a1b2c3.js": `const k="${STRIPE}";\n`,
      "src/pay.test.ts": `const k = "${STRIPE}";\n`,
    });
    writeFileSync(join(dir, "untracked.md"), `KEY=${OPENAI}\n`);
    try {
      const { hits, gap } = await scanTrackedProviderSecrets(dir);
      assert.equal(gap, undefined);
      assert.deepEqual(hits, [
        {
          file: "AGENTS.md",
          labels: ["ai-api-key"],
          locations: [{ file: "AGENTS.md", line: 3, pattern: "ai-api-key" }],
        },
        {
          file: "dist/assets/index-a1b2c3.js",
          labels: ["stripe-key"],
          locations: [{ file: "dist/assets/index-a1b2c3.js", line: 1, pattern: "stripe-key" }],
        },
      ]);
    } finally {
      rmTemp(dir);
    }
  });

  it("fails the row without TruffleHog, and still says coverage is unverified", async () => {
    const dir = repo({ "AGENTS.md": `OPENAI_API_KEY=${OPENAI}\n` });
    execFileSync(
      "git",
      ["-c", "user.email=t@h.example", "-c", "user.name=t", "commit", "-qm", "x"],
      {
        cwd: dir,
      },
    );
    try {
      const r = await fallbackScan(dir);
      assert.equal(r.status, "fail");
      assert.equal(r.severity, "high");
      assert.deepEqual(r.files, ["AGENTS.md"]);
      assert.match(r.detail, /AGENTS\.md \(ai-api-key\)/);
      assert.match(r.detail, /Coverage unverified/);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("fallback finding sources", () => {
  it("keeps each provider location and the unverified Git grep location without exposing values", async () => {
    const generic = "fixture-only-Z9y7-NoCredential";
    const dir = repo({
      "settings.txt": [
        "# Synthetic fixtures",
        `STRIPE_KEY=${STRIPE}; another=${STRIPE}`,
        `OPENAI_API_KEY=${OPENAI}`,
        `STRIPE_KEY=${STRIPE}`,
        `token = "${generic}"`,
      ].join("\r\n"),
    });
    try {
      const r = await fallbackScan(dir);
      assert.equal(r.status, "fail");
      assert.deepEqual(r.files, ["settings.txt"]);
      assert.deepEqual(
        r.findingSources?.map(({ severity, evidence }) => [severity, evidence]),
        [
          [
            "high",
            {
              status: "located",
              locations: [{ file: "settings.txt", line: 2, pattern: "stripe-key" }],
            },
          ],
          [
            "high",
            {
              status: "located",
              locations: [{ file: "settings.txt", line: 3, pattern: "ai-api-key" }],
            },
          ],
          [
            "high",
            {
              status: "located",
              locations: [{ file: "settings.txt", line: 4, pattern: "stripe-key" }],
            },
          ],
          [
            "medium",
            {
              status: "located",
              locations: [{ file: "settings.txt", line: 5, pattern: "git-grep-secret-assignment" }],
            },
          ],
        ],
      );
      assert.equal(
        [STRIPE, OPENAI, generic].some((value) => JSON.stringify(r).includes(value)),
        false,
      );
    } finally {
      rmTemp(dir);
    }
  });

  it("preserves readable fallback locations when a tracked candidate is too large", async () => {
    const dir = repo({
      "large.txt": "x".repeat(2 * 1024 * 1024) + "\n",
      "settings.txt": `STRIPE_KEY=${STRIPE}\n`,
    });
    try {
      const r = await fallbackScan(dir);
      assert.equal(r.status, "fail");
      assert.equal(r.evidenceStatus, "partial");
      assert.equal(r.scanIncomplete, true);
      assert.match(r.detail, /file\(s\) over 2097152 bytes/);
      assert.deepEqual(r.findingSources?.[0]?.evidence, {
        status: "located",
        locations: [{ file: "settings.txt", line: 1, pattern: "stripe-key" }],
      });
    } finally {
      rmTemp(dir);
    }
  });
});

/**
 * gitleaks' rules as pinned data add the vendors kit has no pattern for (kit-research
 * `gitleaks-rules-as-pinned-data-vs-kit`). A Shopify admin token is one: `shpat_` and 32 hex.
 */
describe("gitleaks' rules in the fallback", () => {
  const SHOPIFY = ["shpat", "_", "0123456789abcdef".repeat(2)].join("");

  it("reports a vendor kit lacks by gitleaks rule id, not in test files or for kit's vendors", async () => {
    const dir = repo({
      "config/store.yml": `store_access: ${SHOPIFY}\n`,
      "config/store.test.yml": `store_access: ${SHOPIFY}\n`,
      "dist/app.js": `const k="${STRIPE}";\n`,
    });
    try {
      const { hits, upstream, gap } = await scanTrackedProviderSecrets(dir);
      assert.equal(gap, undefined);
      assert.deepEqual(hits, [
        {
          file: "dist/app.js",
          labels: ["stripe-key"],
          locations: [{ file: "dist/app.js", line: 1, pattern: "stripe-key" }],
        },
      ]);
      assert.deepEqual(upstream, [
        { file: "config/store.yml", labels: ["shopify-access-token"], locations: [] },
      ]);
    } finally {
      rmTemp(dir);
    }
  });

  it("warns on the row without TruffleHog, and skips a file over the cap as a gap", async () => {
    const big = `store_access: ${SHOPIFY}\n${"x".repeat(GITLEAKS_MAX_BYTES)}\n`;
    const dir = repo({ "config/store.yml": `store_access: ${SHOPIFY}\n`, "config/big.yml": big });
    try {
      const r = await fallbackScan(dir);
      assert.equal(r.status, "warn");
      assert.deepEqual(r.files, ["config/store.yml"]);
      assert.match(r.detail, /config\/store\.yml \(shopify-access-token\)/);
      assert.match(r.detail, /gitleaks 8\.30\.1 rules/);
      const { gap } = await scanTrackedProviderSecrets(dir);
      assert.match(
        gap?.reason ?? "",
        /1 file\(s\) over 262144 bytes were not checked against gitleaks/,
      );
    } finally {
      rmTemp(dir);
    }
  });
});

/**
 * GitHub's tokens end in a CRC32 of the token, base62-encoded into six characters with leading
 * zeros (https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/),
 * and npm's follow the same format (https://github.blog/changelog/2021-09-23-npm-has-a-new-access-token-format/).
 * A string of the shape whose checksum does not hold was not issued by either, so the fallback
 * does not report it as that token. These helpers build the checksum with Node's own `zlib.crc32`,
 * apart from the code under test, over the 30 characters after the prefix, in the 0-9A-Za-z order.
 */
describe("providerSecretLabels on GitHub and npm token checksums", () => {
  const ORDER = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const base62 = (n: number) => {
    let out = "";
    for (let v = n; v > 0; v = Math.floor(v / 62)) out = ORDER[v % 62] + out;
    return out.padStart(6, "0");
  };
  const BODY = "FakeKitTestKey0123456789FakeKi";
  const token = (prefix: string, checksum = base62(crc32(BODY))) =>
    [prefix, BODY + checksum].join("_");
  const cases: Array<[string, string]> = [
    ["ghp", "github-classic-pat"],
    ["gho", "github-oauth"],
    ["ghu", "github-server-token"],
    ["ghs", "github-server-token"],
    ["ghr", "github-server-token"],
    ["npm", "npm-token"],
  ];

  it("reports a token whose last six characters are the CRC32 of its body", () => {
    for (const [prefix, label] of cases) {
      assert.deepEqual(providerSecretLabels(`TOKEN=${token(prefix)}`), [label], prefix);
    }
  });

  it("does not report a token of the same shape whose checksum does not hold", () => {
    const wrong = base62((crc32(BODY) + 1) >>> 0);
    for (const [prefix] of cases) {
      assert.deepEqual(providerSecretLabels(`TOKEN=${token(prefix, wrong)}`), [], prefix);
      assert.deepEqual(providerSecretLabels(`TOKEN=${token(prefix, "000000")}`), [], prefix);
    }
  });

  it("still redacts a token whose checksum does not hold: redaction goes by shape", () => {
    for (const [prefix] of cases) {
      const fake = token(prefix, "000000");
      assert.equal(redactSecrets(`TOKEN=${fake}`).includes(fake), false, prefix);
    }
  });

  it("checks no checksum where the format documents none: a longer GitHub token still counts", () => {
    // `ghp_` with 40 characters is not the documented 40-character token, so nothing is checked.
    const longer = ["ghp", `${BODY}0000000000`].join("_");
    assert.deepEqual(providerSecretLabels(longer), ["github-classic-pat"]);
    const fine = ["github", "pat", `${BODY.slice(0, 22)}_${BODY}${BODY}`].join("_");
    assert.deepEqual(providerSecretLabels(fine), ["github-fine-pat"]);
  });
});
