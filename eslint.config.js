// Lean ESLint for kit — a Node/TypeScript CLI (no React/Next). Catches classes
// of bug `tsc` doesn't (unused vars beyond locals, empty blocks, unsafe `any`,
// case-decl leaks). Type-aware rules (e.g. no-floating-promises) are a deliberate
// follow-up — they need the project service wired across the workspace.
//
// ESM because package.json is `"type": "module"`. Dev-only: never shipped (the
// published package is `files: ["dist", ...]`), so kit's zero-runtime-dep holds.
import js from "@eslint/js";
import tseslint from "typescript-eslint";
import globals from "globals";
import { relative, sep } from "node:path";

// Portability, MACHINE-ENFORCED. CLAUDE.md ("You are on Linux; kit also runs on macOS and
// Windows") says to build paths with node:path and to keep bash, `grep -P` and `sed -i` out of
// code that runs on users' machines. These selectors hold the shapes of those rules that are
// precise on kit's own src/ (measured in the PR that added them; kit-research
// `all-code-is-slop-inverse-pyramid-vs-kit`). Paths compared as strings stay prose: every
// selector tried there matched mostly correct code (realpath on both sides, `dirname(d) === d`,
// repository-relative finding keys).
const FS_CALL =
  "/^(existsSync|readFileSync|writeFileSync|appendFileSync|statSync|lstatSync|readdirSync|mkdirSync|rmSync|rmdirSync|unlinkSync|renameSync|copyFileSync|cpSync|openSync|accessSync|realpathSync|chmodSync|symlinkSync|readlinkSync|createReadStream|createWriteStream|readFile|writeFile|appendFile|stat|lstat|readdir|mkdir|rm|rmdir|unlink|rename|copyFile|cp|open|access|realpath|chmod|symlink|readlink|opendir|opendirSync)$/";
const FS_CALLS = `:matches(CallExpression[callee.name=${FS_CALL}], CallExpression[callee.property.name=${FS_CALL}])`;
const PATH_NAME = "/(^path|Path|^dir|Dir|^file|File)$/";
const SHELL_TEXT =
  "/\\bgrep\\s+(-[a-zA-Z]*P|--perl-regexp)|\\bsed\\s+(-[a-zA-Z]*i|--in-place)|\\bbash\\s+-[a-z]*c\\b/";
const SPAWN = "/^(spawn|spawnSync|execFile|execFileSync|exec|execSync)$/";
const POSIX_SHELL = "/^(\\/(usr\\/)?bin\\/)?(ba|z|da)?sh$/";

/** Each rule: the selectors it reports, and what to do instead. */
export const PORTABILITY_RULES = {
  "slash-path": {
    message:
      "Build a filesystem path with node:path join(), not by gluing strings with \"/\" (CLAUDE.md, Paths). " +
      "A label in POSIX notation that is never opened can use posix.join().",
    selectors: [
      // existsSync(`${dir}/${name}`), readFileSync(dir + "/" + name)
      `${FS_CALLS} > TemplateLiteral.arguments > TemplateElement[value.raw=/\\//]`,
      `${FS_CALLS} > BinaryExpression.arguments[operator="+"] Literal[value=/\\//]`,
      // const hookPath = `${hooksDir}/${name}`; const dir = root + "/x"
      `VariableDeclarator[id.name=${PATH_NAME}] > TemplateLiteral.init > TemplateElement[value.raw=/^\\//]`,
      `VariableDeclarator[id.name=${PATH_NAME}] > BinaryExpression.init[operator="+"] Literal[value=/^\\/|\\/$/]`,
    ],
  },
  "posix-shell": {
    message:
      "No bash, sh, `grep -P`, `sed -i` or `bash -c` in code that runs on users' machines: Windows has no POSIX " +
      "shell, and macOS grep and sed differ (CLAUDE.md, Processes and shells). Use node APIs or execFile with a tool's own arguments.",
    selectors: [
      `:matches(Literal[value=${SHELL_TEXT}], TemplateElement[value.raw=${SHELL_TEXT}])`,
      `:matches(CallExpression[callee.name=${SPAWN}], CallExpression[callee.property.name=${SPAWN}]) > Literal.arguments:first-child[value=${POSIX_SHELL}]`,
      `Property[key.name="shell"] > Literal.value[value=${POSIX_SHELL}]`,
    ],
  },
};

/**
 * A rule that reports every node its selectors match. Its option is the allowlist:
 * `{ "<repo-relative file>": { count, reason } }`. A file with exactly `count` hits is quiet;
 * one hit more fails, and so does one fewer, so the count is lowered as hits are fixed.
 */
function selectorRule({ message, selectors }) {
  return {
    meta: {
      type: "problem",
      schema: [
        {
          type: "object",
          additionalProperties: {
            type: "object",
            properties: { count: { type: "integer", minimum: 1 }, reason: { type: "string", minLength: 20 } },
            required: ["count", "reason"],
            additionalProperties: false,
          },
        },
      ],
      messages: {
        hit: `${message} ({{found}} in this file; allowlisted: {{allowed}})`,
        stale: "The portability allowlist in eslint.config.js says {{allowed}} for this file, but {{found}} remain: lower it.",
      },
    },
    create(context) {
      const file = relative(context.cwd, context.filename).split(sep).join("/");
      const allowed = context.options[0]?.[file]?.count ?? 0;
      const hits = [];
      const listeners = Object.fromEntries(selectors.map((s) => [s, (node) => hits.push(node)]));
      listeners["Program:exit"] = (program) => {
        const data = { found: hits.length, allowed };
        if (hits.length > allowed) for (const node of hits) context.report({ node, messageId: "hit", data });
        else if (hits.length < allowed) context.report({ node: program, messageId: "stale", data });
      };
      return listeners;
    },
  };
}

export const portabilityPlugin = {
  rules: Object.fromEntries(Object.entries(PORTABILITY_RULES).map(([name, rule]) => [name, selectorRule(rule)])),
};

/** Existing hits, each with the reason it stays. Lowering a count is free; raising one is a protected change. */
const PORTABILITY_ALLOW = {
  "posix-shell": {
    "src/check-security.ts": {
      count: 3,
      reason:
        "checkServiceExposure runs `sh -c` for `command -v ollama` and `ss`/`netstat`. Without sh (Windows) " +
        "exec fails and the Ollama and Remote API rows read skip, Ollama as `not installed`: a known Windows gap.",
    },
    "src/commands/mcp.ts": {
      count: 1,
      reason:
        "`kit mcp web` runs the bash wizard kit ships (scripts/chatgpt-web-wizard.sh); without bash it prints " +
        "that the setup could not start.",
    },
    "src/incoming-trust/runtime-stage-macos.ts": {
      count: 1,
      reason:
        "macOS only: sealed-candidate.ts returns sealed-platform-unsupported on every other platform before it " +
        "starts this /bin/sh stage.",
    },
  },
};

export default tseslint.config(
  {
    ignores: [
      "dist/",
      "**/dist/",
      "node_modules/",
      "**/node_modules/",
      "coverage/",
      "eslint.config.js",
      "**/* 2.ts", // cloud-sync conflict copies (also gitignored)
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    languageOptions: {
      globals: { ...globals.node },
    },
    rules: {
      // Catch genuinely-dead vars/imports (real value); don't nag about unused
      // function parameters — those are usually interface/signature conformance,
      // and TS owns unused locals via noUnusedLocals. `_`-prefixed opts out.
      "@typescript-eslint/no-unused-vars": [
        "error",
        { args: "none", caughtErrors: "none", ignoreRestSiblings: true, varsIgnorePattern: "^_" },
      ],
      // `any` and redundant escapes are style/safety hints, not bugs — surface
      // them as warnings (visible backlog to chip away) rather than blocking the
      // gate on ~80 pre-existing dynamic-boundary anys.
      "@typescript-eslint/no-explicit-any": "warn",
      "no-useless-escape": "warn",
      // New in eslint 10's recommended set. Both flagged 43 pre-existing sites
      // (33 dead initializers of the `let x = ""; try { x = ... } catch { x = ... }`
      // shape, 10 rethrows that dropped the original error); all are fixed, so
      // these stay at `error` to keep them from creeping back. `preserve-caught-error`
      // in particular protects debuggability — a rethrow without `{ cause }` throws
      // the original stack away.
      "no-useless-assignment": "error",
      "preserve-caught-error": "error",
      // This is a terminal CLI — regexes legitimately match ANSI/control chars
      // (e.g. \x1b colour-code stripping). Not a bug class here.
      "no-control-regex": "off",

      // --- Correctness (error — mechanical to fix, prevents real bugs) ---
      eqeqeq: ["error", "smart"], // === / !== (allows == null idiom)
      "no-throw-literal": "error", // always throw Error objects, not strings
      "no-unneeded-ternary": "error",

      // --- Maintainability metrics (warn — genuine tech-debt signal a skilled
      // reviewer WOULD want surfaced, e.g. createMcpServer at ~774 lines, cli.ts
      // size. Kept honest, not silenced; refactored down over time. ---
      complexity: ["warn", 20], // cyclomatic complexity per function
      "max-lines-per-function": ["warn", { max: 120, skipBlankLines: true, skipComments: true }],
      "max-lines": ["warn", { max: 700, skipBlankLines: true, skipComments: true }],
      "max-depth": ["warn", 4], // nesting depth
      "max-params": ["warn", 5],

      // Deliberately NOT enabled — these flagged clean, intentional patterns in
      // this codebase (noise, not signal), so enabling them would be the wrong
      // kind of strictness:
      //   - no-nested-ternary: the hits were tidy 3-way colour/format pickers.
      //   - no-non-null-assertion: under `strict`, the `!`s are safe-by-construction
      //     (post-bounds-check indexing, map-get after has-check). Churning them
      //     adds risk without removing a real null bug.
    },
  },
  {
    // Type-aware pass — only the two promise rules (not the full typed-recommended,
    // which would add a large new backlog). These catch real bugs an async CLI is
    // prone to: an unawaited promise that silently swallows failures.
    files: ["src/**/*.ts"],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/no-misused-promises": "error",
    },
  },
  {
    // completions.ts generates bash/zsh completion scripts in a template literal
    // where `$` is uniformly escaped (`\$`) — load-bearing for `\${...}` (prevents
    // JS interpolation) and kept on bare `\$x` for a consistent, readable template.
    // De-escaping the bare ones would only create inconsistency + risk.
    files: ["src/completions.ts"],
    rules: { "no-useless-escape": "off" },
  },
  {
    // Zero-LLM invariant, MACHINE-ENFORCED. kit is deterministic and never calls a
    // model — it EMITS prompts for a bring-your-own LLM. That rule was documented in
    // ~35 comments but nothing failed the build if an LLM SDK crept in. This bans the
    // known SDKs in src/ so the most important invariant is enforced like the command
    // contract (public-surface.test.ts), not left to code review. @modelcontextprotocol
    // (MCP transport) is intentionally NOT banned — it is a protocol, not a model client.
    files: ["src/**/*.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: [
                "openai",
                "openai/*",
                "@anthropic-ai/sdk",
                "@anthropic-ai/*",
                "@google/generative-ai",
                "@google/genai",
                "@google-cloud/vertexai",
                "cohere-ai",
                "@mistralai/*",
                "groq-sdk",
                "ollama",
                "replicate",
                "langchain",
                "langchain/*",
                "@langchain/*",
                "llamaindex",
                "ai", // Vercel AI SDK
              ],
              message:
                "kit is ZERO-LLM: no LLM SDK may be imported in src/. kit emits prompts for a bring-your-own model; it never calls one. This invariant is enforced, not advisory.",
            },
          ],
        },
      ],
    },
  },
  {
    // Portability rules above, for code that runs on users' machines: src/ without tests.
    // scripts/ is out of scope: CI and contributors run it, and no .mjs script ships
    // (package.json `files` ships only a .sh and a .ps1 from scripts/).
    files: ["src/**/*.ts"],
    ignores: ["**/*.test.ts", "**/*.test-support.ts"],
    plugins: { "kit-portability": portabilityPlugin },
    rules: {
      "kit-portability/slash-path": "error",
      "kit-portability/posix-shell": ["error", PORTABILITY_ALLOW["posix-shell"]],
    },
  },
  {
    // Test files: keep correctness rules but exempt the size/complexity metrics —
    // a describe() block is one big "function" + long fixtures are normal there.
    files: ["**/*.test.ts"],
    rules: {
      "max-lines-per-function": "off",
      "max-lines": "off",
      complexity: "off",
      // node:test's it()/test() return promises by design — not floating bugs.
      "@typescript-eslint/no-floating-promises": "off",
      "@typescript-eslint/no-misused-promises": "off",
    },
  },
);
