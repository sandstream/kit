import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  countSuppressions,
  countSuppressionsByKind,
  scanSuppressions,
  SUPPRESSION_MARKERS,
} from "./standards-suppressions.js";

/** One real comment per marker row, in the syntax of a language that uses it. */
const SAMPLES: Record<string, string> = {
  semgrep: "run(cmd) // nosemgrep: javascript.audit.rule -- reason",
  eslint: "// eslint-disable-next-line no-console",
  oxlint: "// oxlint-disable-next-line no-unused-vars",
  typescript: "  // @ts-expect-error wrong shape on purpose",
  biome: "// biome-ignore lint/style: reason",
  deno: "// deno-lint-ignore no-explicit-any",
  prettier: "]); // prettier-ignore",
  coverage: "/* istanbul ignore next */",
  "flake8/ruff": "import os  # noqa: F401",
  bandit: "subprocess.call(cmd, shell=True)  # nosec B602",
  mypy: "x = f()  # type: ignore[attr-defined]",
  pyright: "x = f()  # pyright: ignore[reportGeneralTypeIssues]",
  pylint: "# pylint: disable=broad-except",
  "clang-tidy/golangci-lint": "int x = y; // NOLINT(bugprone-narrowing)",
  shellcheck: "# shellcheck disable=SC2086",
  rubocop: "foo # rubocop:disable Style/Foo",
  trivy: "#trivy:ignore:AVD-DS-0002",
  tfsec: "resource x {} # tfsec:ignore:aws-s3-enable-bucket-logging",
  checkov: "# checkov:skip=CKV_AWS_20: public by design",
  hadolint: "# hadolint ignore=DL3008",
  gitleaks: 'token = "example" # gitleaks:allow',
  trufflehog: 'key = "example" # trufflehog:ignore',
  kit: "# kit-ignore L3-image-tag: pinned by digest upstream",
  "kit self-audit": "continue-on-error: true # kit-self-audit: allow-continue-on-error",
};

describe("standards-suppressions — marker table", () => {
  it("has a recognised sample for every marker row", () => {
    const tools = SUPPRESSION_MARKERS.map((marker) => marker.tool);
    assert.deepEqual([...tools].sort(), Object.keys(SAMPLES).sort());
  });

  for (const [tool, line] of Object.entries(SAMPLES)) {
    it(`recognises the ${tool} marker`, () => {
      assert.equal(countSuppressions(line), 1, line);
      const kind = SUPPRESSION_MARKERS.find((marker) => marker.tool === tool)?.kind ?? "";
      assert.deepEqual(countSuppressionsByKind(line), { [kind]: 1 }, line);
    });
  }

  it("gives every marker row a distinct baseline kind of lowercase letters, digits and dashes", () => {
    const kinds = SUPPRESSION_MARKERS.map((marker) => marker.kind);
    assert.equal(new Set(kinds).size, kinds.length);
    for (const kind of kinds) assert.match(kind, /^[a-z0-9]+(?:-[a-z0-9]+)*$/);
  });

  it("recognises every eslint and typescript spelling", () => {
    const lines = [
      "/* eslint-disable */",
      "foo(); // eslint-disable-line no-undef",
      "// eslint-disable-next-line",
      "/* oxlint-disable */",
      "foo(); // oxlint-disable-line no-undef",
      "// oxlint-disable-next-line",
      "// @ts-ignore",
      "// @ts-nocheck",
      "//nolint:errcheck",
    ];
    assert.equal(countSuppressions(lines.join("\n")), lines.length);
  });
});

describe("standards-suppressions — what is not a suppression", () => {
  it("does not count a marker inside a string literal", () => {
    const text = [
      'const fixture = "// nosemgrep: rule";',
      "const other = '# noqa';",
      'const marker = "kit-self-audit: operator-run";',
    ].join("\n");
    assert.equal(countSuppressions(text), 0);
  });

  it("does not count a marker inside a multi-line template or triple-quoted string", () => {
    const text = [
      "const src = `",
      "// eslint-disable-next-line",
      "# noqa",
      "`;",
      'doc = """',
      "# nosec",
      '"""',
    ].join("\n");
    assert.equal(countSuppressions(text), 0);
  });

  it("does not count prose that names a marker mid-comment", () => {
    const text = [
      "/**",
      " * Semgrep honours a `// nosemgrep` comment; we count it.",
      " */",
      "// Opt out with `# kit-self-audit: operator-run` in the header.",
    ].join("\n");
    assert.equal(countSuppressions(text), 0);
  });

  it("reads a glob as a glob, not as a block comment that hides later lines", () => {
    const text = ["ls -d packages/*/ | sort", "# shellcheck disable=SC2086", "echo dist/**/*"];
    assert.equal(countSuppressions(text.join("\n")), 1);
  });
});

describe("standards-suppressions — counting", () => {
  it("counts each chained marker in one comment", () => {
    assert.equal(countSuppressions("import x  # noqa: F401  # type: ignore"), 2);
    assert.deepEqual(countSuppressionsByKind("import x  # noqa: F401  # type: ignore"), {
      "flake8-ruff": 1,
      mypy: 1,
    });
  });

  it("counts each kind apart, so a swapped marker shows as a different kind", () => {
    // kit-research envy-ast-misra-deviation-records-vs-kit: the total stays 2 across the swap.
    const before = ["// eslint-disable-next-line no-console", "// kit-ignore L3-image-tag: why"];
    const after = ["// @ts-ignore", "// nosemgrep"];
    assert.deepEqual(countSuppressionsByKind(before.join("\n")), { eslint: 1, kit: 1 });
    assert.deepEqual(countSuppressionsByKind(after.join("\n")), { semgrep: 1, typescript: 1 });
  });

  it("counts a marker on the first line of a block comment and after its end", () => {
    const text = ["/* eslint-disable", "   no-console */ run(); // nosemgrep"].join("\n");
    assert.equal(countSuppressions(text), 2);
  });

  it("scans a project tree, skipping prose and ignored files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-suppr-"));
    try {
      mkdirSync(join(dir, "src"));
      mkdirSync(join(dir, "node_modules"));
      writeFileSync(join(dir, "src", "a.ts"), "// nosemgrep\nx();\n// @ts-ignore\n");
      writeFileSync(join(dir, "src", "b.ts"), "const clean = 1;\n");
      writeFileSync(join(dir, "README.md"), "Use `// nosemgrep` sparingly.\n// nosemgrep\n");
      writeFileSync(join(dir, "node_modules", "c.js"), "// eslint-disable\n");
      const scan = await scanSuppressions(dir);
      assert.equal(scan.didNotRun, false);
      assert.deepEqual(scan.findings, [
        { file: "src/a.ts", count: 2, kinds: { semgrep: 1, typescript: 1 } },
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
