/**
 * ADR-0011's "Changing a recipient type without lockout", held against what it measured
 * (kit-research `anthropic-openai-crypto-statement-vs-kit`, Plan 6).
 *
 * The ADR is proposed and gates nothing, but its transition rests on two facts that can drift: the
 * Node version that first has ML-KEM in `node:crypto`, and the rule that an unknown stanza is
 * skipped, not refused. When either stops holding, this test fails until the ADR says so.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import * as nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ADR = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "docs",
  "adr",
  "0011-repo-secrets-encrypted-per-recipient.md",
);

/** The section between "Changing a recipient type without lockout" and the next `## ` heading. */
function agility(): string {
  const text = readFileSync(ADR, "utf8");
  const start = text.indexOf("## Changing a recipient type without lockout");
  assert.ok(start >= 0, "ADR-0011 has a 'Changing a recipient type without lockout' section");
  const end = text.indexOf("\n## ", start + 1);
  return text.slice(start, end < 0 ? undefined : end);
}

describe("ADR-0011: changing a recipient type without lockout", () => {
  it("has ML-KEM in node:crypto exactly from the Node version the ADR cites (24.7)", () => {
    const [major = 0, minor = 0] = process.versions.node.split(".").map(Number);
    const expected = major > 24 || (major === 24 && minor >= 7);
    const has = (() => {
      try {
        generateKeyPairSync("ml-kem-768" as "ed25519");
        return typeof (nodeCrypto as { encapsulate?: unknown }).encapsulate === "function";
      } catch {
        return false;
      }
    })();
    assert.equal(has, expected, `node ${process.version}: update the ADR's Node 24.7 claim`);
    assert.match(agility(), /ML-KEM from Node 24\.7/);
  });

  it("skips an unknown stanza, versions the manifest, and ends the dual window", () => {
    const text = readFileSync(ADR, "utf8");
    const decision = text.slice(text.indexOf("## Decision"), text.indexOf("## No lockout"));
    assert.match(decision, /An unknown stanza is ignored/);
    const section = agility();
    for (const term of ["MUST ignore unrecognized stanzas", "manifest_version", "dual_until"])
      assert.ok(section.includes(term), `the section names ${term}`);
    assert.match(section, /### Why the window must end/);
  });
});
