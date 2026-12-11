import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const read = (path: string): string => readFileSync(resolve(root, path), "utf8");

describe("runtime claims in documentation", () => {
  it("describes update checks and opt-in auto-update without a no-phone-home claim", () => {
    const verify = read("docs/VERIFY.md");
    assert.match(verify, /cached version\s+check against the npm registry/);
    assert.match(verify, /\[update\]\.auto = true/);
    assert.doesNotMatch(verify, /No phone-home version-check/);
  });

  it("documents air-gap download suppression and local Semgrep rules", () => {
    const airGap = read("docs/AIR_GAP.md");
    assert.match(airGap, /prevents\s+Bumblebee binary downloads/);
    assert.match(airGap, /explicit\s+local ruleset path can run offline/);
    assert.doesNotMatch(airGap, /Nothing else phones home/);
    assert.doesNotMatch(airGap, /make no network calls regardless/);
  });

  it("keeps supply-chain findings separate from the chained audit log", () => {
    // The feature reference moved from README.md to docs/FEATURES.md (npm's README limit).
    const features = read("docs/FEATURES.md");
    assert.match(features, /findings auto-append to `\.kit-findings\.jsonl`/);
    assert.doesNotMatch(features, /findings auto-append to `\.kit-audit\.jsonl`/);
    assert.doesNotMatch(read("README.md"), /findings auto-append to `\.kit-audit\.jsonl`/);
  });

  it("documents the reachable remote-audit config keys", () => {
    for (const path of ["docs/DATA_FLOW.md", "docs/THREAT_MODEL.md"]) {
      const doc = read(path);
      assert.match(doc, /\[governance\.audit\]\.remote/);
      assert.match(doc, /\[governance\.audit\]\.company_id/);
    }
  });

  it("ships the Monkey Test manual linked from the package README", () => {
    const manifest = JSON.parse(read("package.json")) as { files?: string[] };
    const readme = read("README.md");

    assert.match(readme, /\[docs\/MONKEY_TEST\.md\]\(docs\/MONKEY_TEST\.md\)/);
    assert.ok(manifest.files?.includes("docs/MONKEY_TEST.md"));
  });

  // kit-research anthropic-openai-crypto-statement-vs-kit, plan item 2: a recipient-mode blob in a
  // git remote is harvestable if X25519 falls; passphrase mode uses no public-key cryptography.
  it("says which memory sync mode a break of X25519 exposes, matching the code", () => {
    const doc = read("docs/MEMORY.md");
    const modes = doc.slice(doc.indexOf("### Two encryption modes"));
    const passphraseBullet = modes.slice(0, modes.indexOf("- **Public-key (recipient)**"));
    const recipientBullet = modes.slice(modes.indexOf("- **Public-key (recipient)**"));
    assert.match(passphraseBullet, /uses\s+no\s+public-key\s+cryptography/);
    assert.match(recipientBullet, /depends\s+on\s+X25519\s+alone/);
    assert.match(recipientBullet, /harvest\s+now,\s+decrypt\s+later/);

    const backup = read("src/memory/backup.ts");
    const fn = (name: string): string => {
      const start = backup.indexOf(`export function ${name}(`);
      assert.ok(start >= 0, `${name} is in src/memory/backup.ts`);
      const next = backup.indexOf("\nexport ", start + 1);
      return backup.slice(start, next < 0 ? undefined : next);
    };
    const recipient = fn("backupToRecipient");
    assert.match(recipient, /generateKeyPairSync\("x25519"\)/);
    assert.match(recipient, /diffieHellman\(/);
    const passphrase = fn("backupEncrypted");
    assert.match(passphrase, /deriveKey\(passphrase/);
    assert.doesNotMatch(passphrase, /x25519|diffieHellman|generateKeyPair/);
    assert.match(backup, /function deriveKey\([^)]*\)[^{]*\{\s*return scryptSync\(/);
  });
});

describe("runtime claims in documentation: HOME writes and orchestrators", () => {
  // kit-research tails-amnesia-and-naming-limits-vs-kit (#3) and
  // hersir-omarchy-moshi-remote-agents-vs-kit (#3): HOME writes, --no-auto-install, and
  // external orchestrators that disable hooks (with CI as the non-bypassable floor).
  it("documents HOME writes, --no-auto-install, and external orchestrators with disableAllHooks", () => {
    for (const path of ["docs/DATA_FLOW.md", "docs/THREAT_MODEL.md"]) {
      const doc = read(path);
      assert.match(doc, /~\/\.claude\/skills\/triage/, path);
      assert.match(doc, /~\/\.kit\/memory\.db/, path);
      assert.match(doc, /--no-auto-install/, path);
    }
    const tm = read("docs/THREAT_MODEL.md");
    assert.match(tm, /disableAllHooks/);
    assert.match(tm, /kit check[\s\S]{0,120}kit review/);
  });
});
