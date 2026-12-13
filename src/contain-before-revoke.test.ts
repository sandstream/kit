/**
 * "Contain the host before you revoke" (kit-research `ai-hulud-agent-config-worm-vs-kit` plan 7,
 * `strutil-core-gem-worm-vs-kit` plan 5): every surface that prints a rotate or revoke step for a
 * leaked credential prints the same one line. `kit panic`, `kit secrets incident` and
 * `kit security scan-transcripts` are checked in their own tests (panic.test.ts,
 * secrets-incident-cli.test.ts, security-transcripts.test.ts).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CONTAIN_BEFORE_REVOKE } from "./contain-before-revoke.js";
import { executablesRow } from "./agent-executables.js";
import { checkTranscriptSecrets } from "./check-transcripts.js";
import type { TranscriptScan } from "./scan-transcripts.js";
import { cmdSecretsRotate } from "./secrets-rotate-cli.js";
import { cmdAudit } from "./commands/audit.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** Run `fn` with console.log captured and process.argv set; return the printed lines. */
async function printed(argv: string[], fn: () => Promise<boolean>): Promise<string[]> {
  const out: string[] = [];
  const log = console.log;
  const saved = process.argv;
  console.log = (...a: unknown[]) => void out.push(a.join(" "));
  process.argv = ["node", "kit", ...argv];
  try {
    assert.equal(await fn(), true);
  } finally {
    console.log = log;
    process.argv = saved;
  }
  return out;
}

describe("contain before revoke: the line", () => {
  it("is one fixed sentence that puts containment before revocation", () => {
    assert.doesNotMatch(CONTAIN_BEFORE_REVOKE, /\n/);
    const contain = CONTAIN_BEFORE_REVOKE.indexOf("disconnect");
    const revoke = CONTAIN_BEFORE_REVOKE.indexOf("revoke");
    assert.ok(contain >= 0 && revoke > contain, CONTAIN_BEFORE_REVOKE);
    assert.match(CONTAIN_BEFORE_REVOKE, /clean device/);
  });
});

describe("contain before revoke: where a rotate or revoke step is printed", () => {
  it("kit secrets rotate --from-cli prints it right before the revoke step", async () => {
    const out = await printed(
      ["secrets", "rotate", "GITHUB_TOKEN", "--from-cli"],
      cmdSecretsRotate,
    );
    const line = out.findIndex((l) => l.includes(CONTAIN_BEFORE_REVOKE));
    const revoke = out.findIndex((l) => l.includes("Revoke the old key"));
    assert.ok(line >= 0 && revoke === line + 1, out.join("\n"));
  });

  it("kit audit secrets --target prints it under the rotation list", async (t) => {
    const cwd = mkdtempSync(join(tmpdir(), "kit-contain-audit-"));
    const before = process.cwd();
    t.after(() => {
      process.chdir(before);
      rmTemp(cwd);
    });
    process.chdir(cwd);
    const out = await printed(["audit", "secrets", "--target", "railway"], cmdAudit);
    assert.ok(
      out.some((l) => l.includes(CONTAIN_BEFORE_REVOKE)),
      out.join("\n"),
    );
  });

  it("the agent transcripts row carries it with its rotate advice", async () => {
    const file = "session.jsonl";
    const evidence = { file, line: 1, pattern: "aws-access-key" };
    const scan = async (): Promise<TranscriptScan> => ({
      hits: [{ file, findings: [{ label: "aws-access-key", preview: "AKIA…ZZ", evidence }] }],
      evidenceStatus: "complete",
      directoriesScanned: 1,
      filesScanned: 1,
      gaps: {},
    });
    const row = await checkTranscriptSecrets(scan);
    assert.match(row.suggestion ?? "", /Rotate/);
    assert.ok(row.suggestion?.includes(CONTAIN_BEFORE_REVOKE), row.suggestion);
  });

  it("the native executables row puts it before its rotate advice", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-contain-exe-"));
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, "bin"));
    writeFileSync(join(dir, "bin", "tool"), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]));
    const advice = executablesRow("skill demo", dir)?.suggestion ?? "";
    const line = advice.indexOf(CONTAIN_BEFORE_REVOKE);
    assert.ok(line >= 0 && line < advice.indexOf("rotate credentials"), advice);
  });
});
