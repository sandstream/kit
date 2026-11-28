import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { observeLockfileDriftConfig } from "./lockfile-drift-config.js";

const ciFile = ".github/workflows/install.yml";

function workflow(...steps: string[]) {
  return {
    file: ciFile,
    text: [
      "on: [pull_request]",
      "jobs:",
      "  check:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      ...steps,
    ].join("\n"),
  };
}

function observe(text: string, ...steps: string[]) {
  return observeLockfileDriftConfig(
    { workflows: [workflow(...steps)], npmrc: [{ file: ".npmrc", text }] },
    "",
  );
}

describe("observed lockfile install configuration", () => {
  it("binds the CI coordinates and committed npmrc, with explicit CLI options taking precedence", () => {
    const result = observe(
      "# project settings\r\nstrict-peer-deps = false\r\nlegacy-peer-deps=true # required here\r\ninstall-links = false\r\nignore-scripts=true\r\n",
      "      - run: npm ci --strict-peer-deps --no-ignore-scripts && npm run build",
    );
    assert.ok(result.status === "observed");
    assert.deepEqual(result.profile, {
      graph: { "install-links": false, "legacy-peer-deps": true, "strict-peer-deps": true },
      profile: { "ignore-scripts": false },
    });
    assert.deepEqual(result.regenerationFlags, [
      "--install-links=false",
      "--legacy-peer-deps=true",
      "--strict-peer-deps=true",
    ]);
    assert.deepEqual(result.evidence.npmrc, [
      { file: ".npmrc", line: 2, key: "strict-peer-deps" },
      { file: ".npmrc", line: 3, key: "legacy-peer-deps" },
      { file: ".npmrc", line: 4, key: "install-links" },
      { file: ".npmrc", line: 5, key: "ignore-scripts" },
    ]);
    assert.deepEqual(result.evidence.ci.installs, [
      {
        file: ciFile,
        line: 6,
        cwd: ".",
        command: "ci",
        flags: { graph: { "strict-peer-deps": true }, profile: { "ignore-scripts": false } },
      },
    ]);
  });

  it("reconciles equivalent effective profiles after committed configuration", () => {
    const result = observe(
      "ignore-scripts=true\n",
      "      - run: npm ci",
      "      - run: npm ci --ignore-scripts",
    );
    assert.ok(result.status === "observed");
    assert.deepEqual(result.profile, { graph: {}, profile: { "ignore-scripts": true } });
    assert.equal(result.evidence.ci.installs.length, 2);
    assert.deepEqual(result.regenerationFlags, []);
  });

  it("canonicalizes literal selectors while keeping the fixed command out of the profile", () => {
    const result = observe(
      "include[]=optional\ninclude[]=dev\nomit[]=peer\nproduction=false\n",
      "      - run: npm ci",
    );
    assert.ok(result.status === "observed");
    assert.deepEqual(result.profile, {
      graph: { include: ["dev", "optional"], omit: ["peer"] },
      profile: { production: false },
    });
    assert.deepEqual(result.regenerationFlags, [
      "--include=dev",
      "--include=optional",
      "--omit=peer",
      "--production=false",
    ]);
  });
});

describe("binding configuration to the selected lock root", () => {
  const install = workflow(
    "      - run: npm ci --ignore-scripts",
    "      - working-directory: packages/a",
    "        run: npm ci --legacy-peer-deps",
    "      - working-directory: packages/elsewhere",
    "        run: npm ci --ignore-scripts",
    "      - working-directory: packages/elsewhere",
    "        run: npm ci --no-ignore-scripts",
  );

  it("selects only the matching cwd and its project rc", () => {
    const result = observeLockfileDriftConfig(
      {
        workflows: [install],
        npmrc: [
          { file: "packages/a/.npmrc", text: "strict-peer-deps=false\n" },
          { file: "packages/elsewhere/.npmrc", text: "unmodeled=sibling\n" },
        ],
      },
      "packages/a",
    );
    assert.ok(result.status === "observed");
    assert.deepEqual(result.profile.graph, { "legacy-peer-deps": true, "strict-peer-deps": false });
    assert.deepEqual(
      result.evidence.ci.installs.map(({ file, line, cwd }) => ({ file, line, cwd })),
      [{ file: ciFile, line: 8, cwd: "packages/a" }],
    );
  });

  it("leaves config unverified when the lock root has no matching CI install", () => {
    const result = observeLockfileDriftConfig(
      { workflows: [install], npmrc: [] },
      "packages/other",
    );
    assert.ok(result.status === "unverified");
    assert.equal(result.reason, "ci-install-unobserved");
    assert.deepEqual(result.evidence.ci.installs, []);
  });

  it("leaves an ancestor project rc unresolved when npm could choose a workspace prefix", () => {
    const result = observeLockfileDriftConfig(
      {
        workflows: [install],
        npmrc: [{ file: ".npmrc", text: "ignore-scripts=true\n" }],
      },
      "packages/a",
    );
    assert.ok(result.status === "unverified");
    assert.equal(result.reason, "ambiguous-npmrc-scope");
    assert.equal(result.evidence.ci.installs.length, 1);
  });
});

describe("unverified install configuration", () => {
  it("reports a fixed reason and safe location for unsupported rc without reflecting raw text", () => {
    const result = observe(
      "ignore-scripts=true\nregistry=https://opaque-demo.invalid/private-fixture\n",
      "      - run: npm ci",
    );
    assert.ok(result.status === "unverified");
    assert.equal(result.reason, "unsupported-npmrc");
    assert.deepEqual(result.evidence.npmrcIssue, { file: ".npmrc", line: 2 });
    assert.deepEqual(result.evidence.npmrc, [{ file: ".npmrc", line: 1, key: "ignore-scripts" }]);
    assert.doesNotMatch(JSON.stringify(result), /opaque-demo|registry|private-fixture/);
  });

  it("keeps contradictory scalar settings and coupled flags from yielding an effective profile", () => {
    const cases = [
      [
        observe("ignore-scripts=true\nignore-scripts=false\n", "      - run: npm ci"),
        "unsupported-npmrc",
      ],
      [
        observe("include[]=dev\n", "      - run: npm ci --omit=optional"),
        "ambiguous-install-groups",
      ],
      [
        observe(
          "",
          "      - run: npm ci --ignore-scripts",
          "      - run: npm ci --no-ignore-scripts",
        ),
        "conflicting-effective-profiles",
      ],
    ] as const;
    for (const [result, reason] of cases) {
      assert.ok(result.status === "unverified");
      assert.equal(result.reason, reason);
      assert.ok(result.evidence.ci.installs.length > 0);
    }
  });

  it("does not infer an install when CI hides its working directory", () => {
    const result = observe(
      "",
      "      - run: npm ci",
      "        working-directory: ${{ matrix.cwd }}",
    );
    assert.ok(result.status === "unverified");
    assert.equal(result.reason, "ci-install-incomplete");
    assert.deepEqual(result.evidence.ci.installs, []);
  });

  it("observes a committed lock-off policy without producing regeneration flags", () => {
    const result = observe("package-lock=false\n", "      - run: npm ci");
    assert.ok(result.status === "observed");
    assert.equal(result.regenerationFlags, null);
  });
});
