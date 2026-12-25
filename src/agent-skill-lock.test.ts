import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { websiteSkills } from "./agent-skill-lock.js";
import { runAgentAudit } from "./agent-audit.js";

const lock = (skills: unknown) => JSON.stringify({ version: 2, skills });
const audit = (text: string | null) => {
  const dir = mkdtempSync(join(tmpdir(), "kit-skill-lock-"));
  try {
    if (text !== null) writeFileSync(join(dir, "skills-lock.json"), text);
    return runAgentAudit(dir).filter((r) => r.name === "skills from a website");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

describe("agent-audit: skills from a website", () => {
  it("warns with the skill and the host, and never prints the rest of the address", () => {
    const [row] = audit(
      lock({
        a: { source: "kit.example.invalid", sourceType: "well-known", computedHash: "" },
        b: {
          source: "x",
          sourceUrl: "https://dl.example.invalid/s.zip?t=abc",
          sourceType: "download",
        },
        c: { source: "acme/skills", sourceType: "github", computedHash: "" },
      }),
    );
    assert.equal(row?.status, "warn");
    assert.match(
      row!.detail!,
      /2 skill\(s\).*a \(kit\.example\.invalid\), b \(dl\.example\.invalid\)$/,
    );
  });
  it("has no row without a lock file, or when every skill has a repository", () => {
    assert.deepEqual(audit(null), []);
    assert.deepEqual(audit(lock({ c: { source: "acme/skills", sourceType: "github" } })), []);
    assert.deepEqual(websiteSkills("null"), []);
  });
  it("says so when the lock file cannot be read", () => {
    assert.match(audit("{")[0]!.detail!, /cannot be read/);
  });
});
