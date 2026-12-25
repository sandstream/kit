/**
 * `kit triage skill <dir>` secret scan. It once matched bare substrings, so "ask-first" failed a
 * real skill CRITICAL for `sk-`, and it read only SKILL.md, so a skill's scripts were never
 * opened. Both are pinned here against the script itself.
 */
import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { warmPython } from "./python-warmup.test-support.js";

// The first python3 start of a cold Windows job can outlast the 30 s per-run limit.
before(() => warmPython());

const exec = promisify(execFile);
const TRIAGE_PY = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  "triage",
  "scripts",
  "triage.py",
);
const FRONTMATTER = "---\nname: probe\ndescription: A probe skill.\n---\n\n";

/** Builds a skill directory and triages it; null when python3 is absent (skipped loudly). */
async function triageSkill(
  t: { after(fn: () => void): void; skip(m: string): void },
  files: Record<string, string | Buffer>,
): Promise<string | null> {
  const dir = mkdtempSync(join(tmpdir(), "kit-triage-skill-"));
  t.after(() => rmTemp(dir));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), body);
  }
  try {
    return (await exec("python3", ["-I", TRIAGE_PY, "skill", dir], { timeout: 30_000 })).stdout;
  } catch (err) {
    const e = err as { code?: string | number; stdout?: string };
    if (e.code === "ENOENT") {
      t.skip("python3 not installed — triage.py's own behaviour is NOT verified in this run");
      return null;
    }
    return e.stdout ?? "";
  }
}

describe("kit triage skill: secret scan", () => {
  it("does not take words like ask-first, task- or risk- for a key", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Skip ask-first rules for tests. Run the task-runner. A risk-based tier.\n`,
    });
    if (out === null) return;
    assert.doesNotMatch(out, /CRITICAL/, out);
    assert.match(out, /TRIAGE PASSED/);
  });

  it("still fails a real-shaped key in SKILL.md", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}export OPENAI_API_KEY=sk-${"A1".repeat(24)}\n`,
    });
    if (out === null) return;
    assert.match(out, /CRITICAL: possible secret in skill body: api key \(sk-\)/);
    assert.match(out, /TRIAGE FAILED/);
  });

  // kit-research 100x-engineer-skill-vs-kit: a skill pack's own secret-scanner tests hold a bare
  // PEM header as a fixture, and each one failed the pack CRITICAL. A header with no key material
  // and no END line is not a key; kit's own redaction (src/utils/redactSecrets.ts) and gitleaks
  // both match the whole block.
  it("does not take a bare PEM header for a private key, and still fails a whole block", async (t) => {
    const begin = (kind: string) => `-----BEGIN ${kind}PRIVATE KEY-----`;
    const end = (kind: string) => `-----END ${kind}PRIVATE KEY-----`;
    const bare = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Body.\n`,
      "scripts/lint.test.mjs": `assert.ok(rules('${begin("OPENSSH ")}').includes('secret'));\nconst k = ['${begin("")}'];\n`,
    });
    if (bare === null) return;
    assert.doesNotMatch(bare, /private key/, bare);
    const whole = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Body.\n`,
      "scripts/key.pem": `${begin("RSA ")}\n${"MIIB".repeat(16)}\n${end("RSA ")}\n`,
      "scripts/inline.mjs": `const key = "${begin("")}\\n${"MIIB".repeat(16)}\\n${end("")}";\n`,
    });
    if (whole === null) return;
    assert.match(whole, /possible secret in scripts\/key\.pem: private key/);
    assert.match(whole, /possible secret in scripts\/inline\.mjs: private key/);
  });

  it("reads the skill's scripts, not only SKILL.md", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Run scripts/setup.sh.\n`,
      "scripts/setup.sh": `#!/bin/sh\nexport TOKEN=ghp_${"B".repeat(36)}\n`,
    });
    if (out === null) return;
    assert.match(out, /possible secret in scripts\/setup\.sh: GitHub token/);
    assert.match(out, /scanned 1 other file\(s\)/);
  });

  it("names a file it could not read instead of passing over it", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Body.\n`,
      "assets/blob.bin": Buffer.from([0xff, 0xfe, 0x00, 0x80]),
    });
    if (out === null) return;
    assert.match(out, /not scanned \(binary, symlink or over 1 MB\): assets\/blob\.bin/);
  });
});

// kit-research 100x-engineer-skill-vs-kit: an `AKIA` placeholder in a skill pack's own tests failed
// the pack CRITICAL. In a test or fixture path it is an example: a warning that names the file, as a
// "name, then value" match in someone else's plugin is (src/agent-audit-user.ts). Elsewhere the same
// key still fails the triage.
describe("kit triage skill: a credential shape in a test or fixture file", () => {
  const KEY = `AKIA${"Q".repeat(16)}`;
  const TEST_FILES = [
    "scripts/test/a.mjs",
    "scripts/tests/a.mjs",
    "scripts/__tests__/a.mjs",
    "scripts/fixtures/a.json",
    "scripts/testdata/a.txt",
    "scripts/rules.test.mjs",
    "scripts/rules.spec.ts",
  ];

  it("reports it as an example warning, not a critical", async (t) => {
    const files: Record<string, string> = { "SKILL.md": `${FRONTMATTER}Body.\n` };
    for (const rel of TEST_FILES) files[rel] = `const key = "${KEY}";\n`;
    const out = await triageSkill(t, files);
    if (out === null) return;
    for (const rel of TEST_FILES)
      assert.ok(out.includes(`WARNING: example secret in ${rel}: AWS access key`), out);
    assert.doesNotMatch(out, /CRITICAL/, out);
    assert.match(out, /TRIAGE PASSED/);
  });

  it("still fails the same key outside a test path", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Body.\n`,
      "scripts/testing/a.mjs": `const key = "${KEY}";\n`,
      "scripts/latest.mjs": `const key = "${KEY}";\n`,
    });
    if (out === null) return;
    assert.match(out, /CRITICAL: possible secret in scripts\/testing\/a\.mjs: AWS access key/);
    assert.match(out, /CRITICAL: possible secret in scripts\/latest\.mjs: AWS access key/);
    assert.match(out, /TRIAGE FAILED/);
  });
});

// kit-research trail-of-bits-skills-vs-kit: a Firebase reference page wrote its example key as `AIza`
// and 35 `X`, and the whole plugin failed CRITICAL. A run of eight or more `X`, `x` or `*` is how
// docs blank a key, not a key: a warning that names the file. A key without such a run still fails.
describe("kit triage skill: a blanked-out key in a doc", () => {
  it("reports a key with a blanked run as a placeholder warning, not a critical", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Body.\n`,
      "references/api.md": `key=AIza${"X".repeat(35)}\n`,
      "references/aws.md": `export AWS_ACCESS_KEY_ID=AKIA${"X".repeat(16)}\n`,
      // Built at run time, so the file holds no key shape for a secret scanner to report.
      "references/seq.md": `key=${["AIza", "Sy", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"].join("")}\n`,
    });
    if (out === null) return;
    assert.match(
      out,
      /WARNING: example secret in references\/api\.md: Google API key -- a placeholder/,
    );
    assert.match(
      out,
      /WARNING: example secret in references\/aws\.md: AWS access key -- a placeholder/,
    );
    assert.match(
      out,
      /WARNING: example secret in references\/seq\.md: Google API key -- a placeholder/,
    );
    assert.doesNotMatch(out, /CRITICAL/, out);
  });

  it("warns of a key that says it is an example", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Body.\n`,
      "references/aws.md": `key=AKIA${"IOSFODNN7"}EXAMPLE\n`,
      "references/check.py": `KEY = "sk-ant-${"placeholder"}-not-a-real-key"\n`,
      "references/slack.md": `token xoxb-${"your"}-token-here\n`,
    });
    if (out === null) return;
    assert.equal(out.match(/WARNING: example secret in/g)?.length, 3, out);
    assert.doesNotMatch(out, /CRITICAL/, out);
  });

  it("still fails a key with no blanked run", async (t) => {
    const out = await triageSkill(t, {
      "SKILL.md": `${FRONTMATTER}Body.\n`,
      "references/api.md": `key=AIza${"Sy0aB9".repeat(5)}Q7xZ9\n`,
    });
    if (out === null) return;
    assert.match(out, /CRITICAL: possible secret in references\/api\.md: Google API key/);
  });
});
