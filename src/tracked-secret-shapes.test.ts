/**
 * The `secrets scan` fallback without TruffleHog, measured in kit-research#230: an unquoted
 * `OPENAI_API_KEY=sk-proj-…` in a committed AGENTS.md and a Stripe key in a committed dist bundle
 * both passed as "Git grep found no matches", while `kit security scan-staged` blocked them.
 * All keys below are synthetic.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { checkSecretsInCode } from "./check-security.js";
import { providerSecretLabels, scanTrackedProviderSecrets } from "./tracked-secret-shapes.js";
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
        { file: "AGENTS.md", labels: ["ai-api-key"] },
        { file: "dist/assets/index-a1b2c3.js", labels: ["stripe-key"] },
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
