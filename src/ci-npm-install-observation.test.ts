import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { observeCiNpmInstalls } from "./ci-npm-install-observation.js";

const file = ".github/workflows/ci.yml";

function workflow(...steps: string[]): string {
  return [
    "on: [pull_request]",
    "jobs:",
    "  verify:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    ...steps,
  ].join("\n");
}

describe("CI install observation", () => {
  it("emits the immutable workflow coordinate and scoped install flags", () => {
    const text = workflow(
      "      - uses: actions/checkout@v4",
      "      - name: Install",
      "        working-directory: './packages/core'",
      "        run: npm ci --ignore-scripts && npm run build",
    ).replaceAll("\n", "\r\n");
    assert.deepEqual(observeCiNpmInstalls([{ file, text }]), {
      status: "complete",
      installs: [
        {
          file,
          line: 9,
          cwd: "packages/core",
          command: "ci",
          flags: { graph: {}, profile: { "ignore-scripts": true } },
        },
      ],
      gaps: [],
    });
  });

  it("uses the physical command line inside a literal block and inherits job defaults", () => {
    const text = [
      "defaults:",
      "  run:",
      "    working-directory: packages/outer",
      "jobs:",
      "  verify:",
      "    runs-on: windows-latest",
      "    defaults:",
      "      run:",
      "        shell: bash",
      "        working-directory: packages/inner",
      "    steps:",
      "      - run: |",
      "          echo start",
      "          npm i --install-links",
    ].join("\n");
    assert.deepEqual(observeCiNpmInstalls([{ file, text }]), {
      status: "complete",
      installs: [
        {
          file,
          line: 14,
          cwd: "packages/inner",
          command: "install",
          flags: { graph: { "install-links": true }, profile: {} },
        },
      ],
      gaps: [],
    });
  });

  it("leaves direct installs unobserved in a supported workflow with none", () => {
    const text = workflow("      - run: echo 'npm ci' && npm run build");
    assert.deepEqual(observeCiNpmInstalls([{ file, text }]), {
      status: "unobserved",
      installs: [],
      gaps: [],
    });
  });
});

describe("compatible CI install profiles", () => {
  const first = { file, text: workflow("      - run: npm ci --ignore-scripts=false --omit dev") };
  const second = (command: string, cwd?: string) => ({
    file: ".github/workflows/other.yaml",
    text: cwd
      ? workflow(`      - run: ${command}`, `        working-directory: ${cwd}`)
      : workflow(`      - run: ${command}`),
  });

  it("accepts equivalent literal flags in either declaration order", () => {
    const observation = observeCiNpmInstalls([
      first,
      second("npm ci --omit=dev --no-ignore-scripts"),
    ]);
    assert.equal(observation.status, "complete");
    assert.equal(observation.installs.length, 2);
    assert.deepEqual(observation.installs[0].flags, observation.installs[1].flags);
  });

  it("keeps conflicting declarations visible and treats different cwd scopes independently", () => {
    const other = second("npm ci --omit=dev");
    const observation = observeCiNpmInstalls([first, other]);
    assert.equal(observation.status, "incomplete");
    assert.equal(observation.installs.length, 2);
    assert.deepEqual(observation.gaps, [
      { code: "conflicting-install-profiles", source: { file: other.file, line: 6 } },
    ]);
    assert.equal(
      observeCiNpmInstalls([first, second("npm ci --omit=dev", "apps/site")]).status,
      "complete",
    );
  });
});

describe("untrusted or unreadable CI declarations", () => {
  for (const [steps, code, line] of [
    [
      ["      - run: npm ci", "        working-directory: ${{ matrix.path }}"],
      "unsupported-working-directory",
      7,
    ],
    [
      ["      - run: npm ci", "        working-directory: ../outside"],
      "unsupported-working-directory",
      7,
    ],
    [
      ["      - run: npm ci", "        env: { NPM_CONFIG_OMIT: opaque-fixture-value }"],
      "unsupported-environment",
      7,
    ],
    [["      - run: npm ci", "        shell: pwsh"], "unsupported-shell", 6],
    [["      - run: npm ci --registry=opaque-fixture-value"], "unsupported-command", 6],
    [["      - run: npm ci", "          --omit=dev"], "unsupported-command", 6],
    [["      - run: >", "          npm ci", "          npm install"], "unsupported-command", 6],
  ] as const) {
    it(`preserves no raw input in the ${code} gap at line ${line}`, () => {
      const result = observeCiNpmInstalls([{ file, text: workflow(...steps) }]);
      assert.deepEqual(result, {
        status: "incomplete",
        installs: [],
        gaps: [{ code, source: { file, line } }],
      });
      assert.doesNotMatch(
        JSON.stringify(result),
        /opaque-fixture-value|matrix\.path|registry|\/outside/,
      );
    });
  }

  it("marks a reusable workflow incomplete without losing a separately visible install", () => {
    const text =
      workflow("      - run: npm ci") +
      "\n  other:\n    uses: owner/repo/.github/workflows/private.yml@v1";
    const result = observeCiNpmInstalls([{ file, text }]);
    assert.equal(result.status, "incomplete");
    assert.equal(result.installs.length, 1);
    assert.deepEqual(result.gaps, [{ code: "reusable-workflow", source: { file, line: 8 } }]);
  });

  it("rejects unsafe paths without exposing their text", () => {
    assert.deepEqual(
      observeCiNpmInstalls([
        { file: "/private/opaque-fixture-value", text: workflow("      - run: npm ci") },
      ]),
      {
        status: "incomplete",
        installs: [],
        gaps: [{ code: "unsupported-workflow" }],
      },
    );
  });
});
