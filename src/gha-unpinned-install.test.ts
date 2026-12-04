import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { auditUnpinnedInstalls } from "./gha-unpinned-install.js";
import { auditWorkflow } from "./gha-audit.js";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** A workflow with one job whose single step runs `script` (one line or a `|` block). */
const wf = (...script: string[]): string =>
  [
    "on: push",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    ...(script.length === 1
      ? [`      - run: ${script[0]}`]
      : ["      - run: |", ...script.map((l) => `          ${l}`)]),
  ].join("\n") + "\n";

/** The packages flagged for a run script, as `name` (unpinned) or `?name` (unverifiable). */
const flagged = (...script: string[]): string[] =>
  auditUnpinnedInstalls(wf(...script), "ci.yml").map((f) =>
    f.severity === "low" ? `?${f.detail.split("`")[1]}` : f.detail.split("`")[1],
  );

describe("auditUnpinnedInstalls: the cursor/plugins shape", () => {
  it("flags ajv and ajv-formats, not fast-check@4.5.3, with the file line", () => {
    const rows = auditUnpinnedInstalls(
      wf("npm install --no-save ajv ajv-formats fast-check@4.5.3"),
      "validate-plugins.yml",
    );
    assert.deepEqual(
      rows.map((r) => r.name),
      [
        "unpinned install ajv (validate-plugins.yml)",
        "unpinned install ajv-formats (validate-plugins.yml)",
      ],
    );
    assert.match(rows[0].detail, /^validate-plugins\.yml:6: /);
    assert.equal(rows[0].severity, "medium");
    assert.equal(rows[0].status, "warn");
    assert.equal(rows[0].category, "supply-chain");
    assert.equal(rows[0].rule?.id, "CWE-1357");
    assert.match(rows[0].suggestion ?? "", /ajv@<exact version>/);
    assert.match(rows[0].suggestion ?? "", /lockfile/);
  });

  it("is part of auditWorkflow", () => {
    const names = auditWorkflow(wf("npm i ajv"), "ci.yml").map((f) => f.name);
    assert.ok(names.includes("unpinned install ajv (ci.yml)"));
  });
});

describe("auditUnpinnedInstalls: one shape per manager", () => {
  it("npm install, npm i, npm add, -g, and a scoped name", () => {
    assert.deepEqual(flagged("npm i -g --ignore-scripts @anthropic-ai/claude-code"), [
      "@anthropic-ai/claude-code",
    ]);
    assert.deepEqual(flagged("npm add left-pad"), ["left-pad"]);
    assert.deepEqual(flagged("npm install --global typescript@5.4.5 eslint"), ["eslint"]);
  });

  it("npx <name> and npx -p <name>, but not the command after -p", () => {
    assert.deepEqual(flagged("npx --yes cowsay hello"), ["cowsay"]);
    assert.deepEqual(flagged("npx cowsay@1.6.0 hello"), []);
    assert.deepEqual(flagged("npx -p typescript tsc --noEmit"), ["typescript"]);
    assert.deepEqual(flagged("npx --package=typescript@5.4.5 tsc"), []);
    assert.deepEqual(flagged("npm exec -- cowsay hi"), ["cowsay"]);
  });

  it("pnpm add and pnpm dlx", () => {
    assert.deepEqual(flagged("pnpm add -D vitest"), ["vitest"]);
    assert.deepEqual(flagged("pnpm dlx create-vite app"), ["create-vite"]);
  });

  it("yarn add, yarn global add and yarn dlx", () => {
    assert.deepEqual(flagged("yarn add --dev jest@29.7.0 ts-jest"), ["ts-jest"]);
    assert.deepEqual(flagged("yarn global add serve"), ["serve"]);
    assert.deepEqual(flagged("yarn dlx degit user/repo"), ["degit"]);
  });

  it("bun add, bunx and bun x", () => {
    assert.deepEqual(flagged("bun add zod"), ["zod"]);
    assert.deepEqual(flagged("bunx prettier --check ."), ["prettier"]);
    assert.deepEqual(flagged("bun x tsc"), ["tsc"]);
  });

  it("pip, pip3 and python -m pip install without ==", () => {
    assert.deepEqual(flagged("pip install requests==2.32.3 rich"), ["rich"]);
    assert.deepEqual(flagged("pip3 install --user 'urllib3>=2'"), ["urllib3>=2"]);
    assert.deepEqual(flagged("python3 -m pip install --upgrade pip"), ["pip"]);
    assert.deepEqual(flagged("python -m pip install 'black[d]==24.4.2'"), []);
  });

  it("pipx install and pipx run without ==", () => {
    assert.deepEqual(flagged("pipx install poetry"), ["poetry"]);
    assert.deepEqual(flagged("pipx install poetry==1.8.3"), []);
    assert.deepEqual(flagged("pipx run cowsay -t hi"), ["cowsay"]);
    assert.deepEqual(flagged("pipx run --spec ruff==0.5.0 ruff check"), []);
  });

  it("uvx and uv tool install without ==", () => {
    assert.deepEqual(flagged("uvx ruff check ."), ["ruff"]);
    assert.deepEqual(flagged("uvx ruff==0.5.0 check ."), []);
    assert.deepEqual(flagged("uvx ruff@0.5.0 check ."), []);
    assert.deepEqual(flagged("uvx --from 'black>=24' black ."), ["black>=24"]);
    assert.deepEqual(flagged("uv tool install pre-commit"), ["pre-commit"]);
  });
});

describe("auditUnpinnedInstalls: what counts as unpinned", () => {
  it("@latest, @next, a range, a partial version and a dist-tag", () => {
    assert.deepEqual(flagged("npm i -g npm@latest a@next b@^1.2.3 c@~1.2.3 d@>=1 e@* f@1 g@beta"), [
      "npm@latest",
      "a@next",
      "b@^1.2.3",
      "c@~1.2.3",
      "d@>=1",
      "e@*",
      "f@1",
      "g@beta",
    ]);
  });

  it("an exact version, a prerelease and a scoped exact version are pinned", () => {
    assert.deepEqual(flagged("npm i a@1.2.3 b@1.0.0-rc.1 @s/c@2.0.0"), []);
  });

  it("a name from a variable is unverifiable, not pinned", () => {
    assert.deepEqual(flagged('npm install -g "$TOOL"'), ["?$TOOL"]);
    assert.deepEqual(flagged("pip install ${{ inputs.pkg }}"), ["?${{inputs.pkg}}"]);
  });

  it("a git dependency is pinned only by a full commit", () => {
    const sha = "0123456789abcdef0123456789abcdef01234567";
    assert.deepEqual(flagged(`npm i github:o/r#${sha}`), []);
    assert.deepEqual(flagged(`pip install git+https://github.com/o/r@${sha}`), []);
    assert.deepEqual(flagged("npm i o/r#main"), ["o/r#main"]);
    assert.deepEqual(flagged("pip install git+https://github.com/o/r"), [
      "git+https://github.com/o/r",
    ]);
  });
});

describe("auditUnpinnedInstalls: what is not flagged", () => {
  it("lockfile installs: npm ci, bare npm/pnpm/yarn/bun install", () => {
    assert.deepEqual(flagged("npm ci", "npm install", "pnpm install", "yarn install", "bun i"), []);
    assert.deepEqual(flagged("npm install --ignore-scripts --no-audit"), []);
  });

  it("pip -r, pip install . and -e .", () => {
    assert.deepEqual(
      flagged("pip install -r requirements.txt", "pip install .", "pip install -e ."),
      [],
    );
    assert.deepEqual(flagged("pip install --requirement=dev.txt -c constraints.txt"), []);
  });

  it("local paths and tarballs", () => {
    assert.deepEqual(flagged('npm i "../$TARBALL" --omit=dev', "npm i ./pkg ./x.tgz"), []);
    assert.deepEqual(flagged("pip install dist/kit-1.0-py3-none-any.whl /tmp/x.tar.gz"), []);
  });

  it("a uses: line, an echo and a comment", () => {
    const content = [
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/setup-node@v4",
      "      - run: |",
      "          # npm i left-pad",
      '          echo "npm i left-pad"',
    ].join("\n");
    assert.deepEqual(auditUnpinnedInstalls(content, "ci.yml"), []);
  });
});

describe("auditUnpinnedInstalls: parsing", () => {
  it("a multi-line block, && chains and the line of each command", () => {
    const rows = auditUnpinnedInstalls(
      wf("set -e", "npm ci && npm i -g serve", "cd x; pip install rich"),
      "ci.yml",
    );
    assert.deepEqual(
      rows.map((r) => r.detail.split(": ")[0]),
      ["ci.yml:8", "ci.yml:9"],
    );
  });

  it("a \\ continuation with flags between the command and the names", () => {
    assert.deepEqual(flagged("npm install \\", "  --no-save \\", "  ajv \\", "  x@1.0.0"), ["ajv"]);
    assert.deepEqual(flagged("sudo -E env CI=1 npm i -g serve"), ["serve"]);
  });

  it("reports each package once per file", () => {
    assert.deepEqual(flagged("npm i ajv", "npm i ajv"), ["ajv"]);
  });
});

describe("auditUnpinnedInstalls: kit's own workflows", () => {
  it("finds nothing in this repository's .github/workflows", () => {
    const dir = join(REPO_ROOT, ".github", "workflows");
    const files = readdirSync(dir).filter((f) => /\.ya?ml$/.test(f));
    assert.ok(files.length > 5);
    const rows = files.flatMap((f) => auditUnpinnedInstalls(readFileSync(join(dir, f), "utf8"), f));
    assert.deepEqual(
      rows.map((r) => r.detail),
      [],
    );
  });
});
