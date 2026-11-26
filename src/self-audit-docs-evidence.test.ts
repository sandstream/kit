import { it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runDocsClaimsAudit } from "./self-audit-docs.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function makeRepo(t: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-docs-evidence-"));
  t.after(() => rmTemp(root));
  for (const [rel, body] of Object.entries(files)) {
    const file = join(root, rel);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, body, "utf8");
  }
  return root;
}

const MODELED_FLAGS = { "x-kit-args-modeled": true, "x-kit-accepted-flags": [] };

it("keeps all matched documentation positions beyond the displayed examples", (t) => {
  const file = "docs/claims.md";
  const root = makeRepo(t, {
    "contracts/kit.opencli.json": JSON.stringify({ commands: { check: MODELED_FLAGS } }),
    [file]: [
      "# Claims",
      "",
      "`kit fabricate`",
      ...Array.from({ length: 8 }, () => "`kit check --fabricated`"),
      "```toml",
      "# .kit.toml",
      "[fabricated]",
      "```",
      "Set KIT_FIXTURE_UNDECLARED.",
    ].join("\r\n"),
  });

  const results = runDocsClaimsAudit(root);
  const positions = [
    { name: "documented commands", lines: [3] },
    { name: "documented flags", lines: [4, 5, 6, 7, 8, 9, 10, 11] },
    { name: "documented config sections", lines: [14] },
    { name: "documented env vars", lines: [16] },
  ];
  for (const { name, lines } of positions) {
    const result = results.find((row) => row.name === name);
    assert.equal(result?.status, "fail");
    assert.deepEqual(
      result?.findingSources,
      lines.map((line) => ({
        severity: "medium",
        evidence: { status: "located", locations: [{ file, line, pattern: "R14-docs-claims" }] },
      })),
    );
  }
});

it("locates unverified flag claims and uses reported labels for absence", (t) => {
  const file = "docs/probe.md";
  const root = makeRepo(t, {
    "contracts/kit.opencli.json": JSON.stringify({
      commands: {
        check: MODELED_FLAGS,
        probe: { "x-kit-args-modeled": false },
      },
    }),
    [file]: "# Probe\n\n`kit probe --unmodeled`\n",
    "src/cli.ts":
      'const COMMAND_REGISTRY = {\n  probe: { handler: cmdProbe, stability: "stable" },\n};',
  });

  const results = runDocsClaimsAudit(root);
  const flags = results.find((row) => row.name === "documented flags");
  assert.equal(flags?.status, "warn");
  assert.equal(flags?.didNotRun, true);
  assert.deepEqual(flags?.findingSources, [
    {
      severity: "medium",
      evidence: { status: "located", locations: [{ file, line: 3, pattern: "R14-docs-claims" }] },
    },
  ]);

  const absent = results.find((row) => row.name === "flag validation");
  assert.equal(absent?.severity, "low");
  assert.deepEqual(absent?.files, ["src/flag-surface.ts"]);
  assert.deepEqual(absent?.findingSources, [
    {
      severity: "low",
      evidence: {
        status: "missing",
        reported: [{ file: "src/flag-surface.ts", pattern: "R14-docs-claims" }],
      },
    },
  ]);
  const inverse = results.find((row) => row.name === "undocumented commands");
  assert.equal(inverse?.status, "fail");
  assert.deepEqual(inverse?.findingSources, [
    {
      severity: "medium",
      evidence: { status: "missing", reported: [{ pattern: "R14-docs-claims" }] },
    },
  ]);
});
