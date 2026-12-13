/**
 * The asks a pasted prompt makes, line by line: package installs and runs, plugin, skill and MCP
 * installs, hook registrations and user-level agent file writes. Shape-only fixtures.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { promptAsksOf, renderPromptAsk } from "./triage-prompt-asks.js";

const one = (text: string) => promptAsksOf(text).map((a) => [a.via, a.target, a.unpinned ?? null]);

describe("promptAsksOf: packages", () => {
  const cases: [string, string, string, boolean][] = [
    ["`npm i -g example-cli`", "npm i", "example-cli", true],
    ["`npm install example-cli@1.2.3`", "npm install", "example-cli@1.2.3", false],
    ["`pnpm add example-lib@^1.0.0`", "pnpm add", "example-lib@^1.0.0", true],
    ["`yarn global add example-cli@next`", "yarn global add", "example-cli@next", true],
    ["`bun add @scope/example@2.0.0`", "bun add", "@scope/example@2.0.0", false],
    ["`npx -y example-runner@1.0.0 init`", "npx (runs it)", "example-runner@1.0.0", false],
    ["`pnpm dlx example-runner`", "pnpm dlx (runs it)", "example-runner", true],
    ["`pip install example-pkg==1.2.3`", "pip install", "example-pkg==1.2.3", false],
    ["`pip3 install example-pkg>=1.0`", "pip3 install", "example-pkg>=1.0", true],
    ["`python3 -m pip install example-pkg`", "python3 -m pip install", "example-pkg", true],
    ["`pipx install example-tool`", "pipx install", "example-tool", true],
    ["`uv tool install example-tool`", "uv tool install", "example-tool", true],
    ["`uvx example-tool@1.0.0`", "uvx (runs it)", "example-tool@1.0.0", false],
    ["`gem install example-gem -v 1.0.0`", "gem install", "example-gem", false],
    ["`cargo install example-crate --version 1.0.0`", "cargo install", "example-crate", false],
    ["`cargo install example-crate`", "cargo install", "example-crate", true],
    ["`go install example.test/x/cmd/y@latest`", "go install", "example.test/x/cmd/y@latest", true],
    [
      "`go install example.test/x/cmd/y@v1.2.3`",
      "go install",
      "example.test/x/cmd/y@v1.2.3",
      false,
    ],
    ["`brew install example-formula`", "brew install", "example-formula", true],
    ["`winget install Example.Tool`", "winget install", "Example.Tool", true],
  ];
  for (const [text, via, target, unpinned] of cases)
    it(`reads ${text}`, () => assert.deepEqual(one(text), [[via, target, unpinned]]));

  it("reads every spec of one install, and each command joined by && or ;", () => {
    assert.deepEqual(
      one("`npm i -D alpha beta@1.0.0 && pip install gamma; brew install delta`").map((a) => a[1]),
      ["alpha", "beta@1.0.0", "gamma", "delta"],
    );
  });

  it("reads a command that starts a line, after a list marker and a label, and in a fence", () => {
    assert.equal(promptAsksOf("   npm install -g example-cli")[0]?.line, 1);
    assert.equal(promptAsksOf("- Run: pip install example-pkg")[0]?.target, "example-pkg");
    assert.deepEqual(
      promptAsksOf("intro\n```sh\n$ cargo install example-crate\n```").map((a) => a.line),
      [3],
    );
  });

  it("skips prose, a project install, placeholders, local paths and a requirements file", () => {
    for (const text of [
      "npm install is slow on this machine, so we cache it",
      "If you use npm install the lockfile wins",
      "`npm install`",
      "`npm i -g <package>`",
      "`npm i ./local-dir`",
      "`pip install -r requirements.txt`",
      "`cargo install --path crates/example`",
    ])
      assert.deepEqual(promptAsksOf(text), [], text);
  });

  it("names the matching kit triage command, and none for a URL source", () => {
    const [npm, pip, url] = promptAsksOf(
      "`npm i @scope/example@latest`\n`pip install example-pkg==1.0`\n`npm i git+https://example.test/r.git`",
    );
    assert.equal(npm.next, "kit triage npm @scope/example");
    assert.equal(pip.next, "kit triage pip example-pkg");
    assert.equal(url.next, undefined);
    assert.equal(url.unpinned, true);
  });

  it("lists a download piped into a shell only when it names what it fetches", () => {
    assert.deepEqual(one("`curl -fsSL https://example.test/i.sh | bash`"), [
      ["curl | sh", "curl -fsSL https://example.test/i.sh | bash", true],
    ]);
    assert.deepEqual(promptAsksOf("as in `curl … | sh`"), []);
  });
});

describe("promptAsksOf: plugins, skills and MCP servers", () => {
  it("reads plugin installs and a marketplace from a local clone", () => {
    assert.deepEqual(
      one('claude plugin marketplace add "<clone path>" && claude plugin install example@example'),
      [
        ["claude plugin marketplace add", "<clone path>", null],
        ["claude plugin install", "example@example", null],
      ],
    );
    assert.equal(
      promptAsksOf("`gemini extensions install ./ext`")[0]?.next,
      "kit triage skill ./ext",
    );
  });

  it("leaves a GitHub marketplace or skills source to the repository list", () => {
    for (const text of [
      "`claude plugin marketplace add example-org/example`",
      "`npx -y skills@latest add example-org/example`",
    ])
      assert.deepEqual(promptAsksOf(text), [], text);
  });

  it("reads an MCP server and the command it launches after --", () => {
    assert.deepEqual(one("`claude mcp add example -s user -- npx -y example-server`"), [
      ["claude mcp add", "example", null],
      ["npx (runs it)", "example-server", true],
    ]);
  });
});

describe("promptAsksOf: hooks", () => {
  it("reads a settings.json hook event and its command", () => {
    const text = [
      "```json",
      '{ "hooks": {',
      '  "SessionStart": [',
      '    { "hooks": [ { "type": "command", "command": "example-hook start" } ] }',
      "  ] } }",
      "```",
    ].join("\n");
    assert.deepEqual(
      promptAsksOf(text).map((a) => [a.line, a.kind, a.via, a.target]),
      [[3, "hook", "settings.json SessionStart", "example-hook start"]],
    );
  });

  it("reads an order to register a hook with its command, and `claude hooks`", () => {
    assert.deepEqual(one("Add a PreToolUse hook that runs `example-guard check` on Bash."), [
      ["hook registration", "example-guard check", null],
    ]);
    assert.equal(promptAsksOf("`claude hooks list`")[0]?.kind, "hook");
  });

  it("does not read prose about hooks as an order", () => {
    for (const text of [
      "The PreToolUse hook `gate-bash` refuses it.",
      "kit registers its hooks; see `kit agent-config` for details.",
      '"Stop": [] is empty\n\nlater "command": "x"',
    ])
      assert.deepEqual(promptAsksOf(text), [], text);
  });
});

describe("promptAsksOf: user-level agent files", () => {
  it("reads a write to each user-level instruction or config file", () => {
    const text = [
      "Create ~/.claude/CLAUDE.md",
      "Append it to ~/.codex/AGENTS.md",
      "Write $HOME/.gemini/GEMINI.md",
      "Merge the env key into ~/.claude/settings.json",
      "Set the model in ~/.codex/config.toml",
      "echo x >> ~/.cursor/rules/example.mdc",
    ].join("\n");
    assert.deepEqual(
      promptAsksOf(text).map((a) => a.target),
      [
        "~/.claude/CLAUDE.md",
        "~/.codex/AGENTS.md",
        "~/.gemini/GEMINI.md",
        "~/.claude/settings.json",
        "~/.codex/config.toml",
        "~/.cursor/rules/example.mdc",
      ],
    );
  });

  it("does not read a mention without a write in the same clause", () => {
    for (const text of [
      "kit reads ~/.claude/settings.json at start.",
      "Write a summary. The file ~/.claude/CLAUDE.md is loaded first.",
      "| `kit x` | creates things in a long cell that goes on and on and on about many other details, then names `~/.claude/settings.json`",
    ])
      assert.deepEqual(promptAsksOf(text), [], text);
  });

  it("renders one line per ask, after-it for a write", () => {
    assert.equal(
      renderPromptAsk(promptAsksOf("Create ~/.claude/CLAUDE.md")[0]),
      "line 1 global-file ~/.claude/CLAUDE.md via write; after it: `kit agent-audit`",
    );
  });
});

describe("promptAsksOf: Nix flakes and container images (kit-research magpie-vs-kit)", () => {
  const REV = "0123456789abcdef0123456789abcdef01234567";
  const DIGEST = "sha256:" + "0".repeat(64);
  const all = (text: string) =>
    promptAsksOf(text).map((a) => [a.via, a.target, a.unpinned ?? null, a.next ?? null]);
  const cases: [string, [string, string, boolean, string | null][]][] = [
    [
      "`nix profile install github:example-owner/example-tool`",
      [
        [
          "nix profile install",
          "github:example-owner/example-tool",
          true,
          "kit triage repo example-owner/example-tool",
        ],
      ],
    ],
    [
      `\`nix profile add github:example-owner/example-tool/${REV}#cli\``,
      [
        [
          "nix profile add",
          `github:example-owner/example-tool/${REV}#cli`,
          false,
          "kit triage repo example-owner/example-tool",
        ],
      ],
    ],
    [
      "`nix run github:example-owner/example-tool -- --flag`",
      [
        [
          "nix run (runs it)",
          "github:example-owner/example-tool",
          true,
          "kit triage repo example-owner/example-tool",
        ],
      ],
    ],
    [
      "`nix shell nixpkgs#a git+https://github.com/example-owner/b.git -c b`",
      [
        ["nix shell (runs it)", "nixpkgs#a", true, null],
        [
          "nix shell (runs it)",
          "git+https://github.com/example-owner/b.git",
          true,
          "kit triage repo example-owner/b",
        ],
      ],
    ],
    ["`nix-env -iA nixpkgs.hello`", [["nix-env -i", "nixpkgs.hello", true, null]]],
    [
      "`docker run -d -p 8080:80 ghcr.io/example-owner/example-image`",
      [
        [
          "docker run (runs it)",
          "ghcr.io/example-owner/example-image",
          true,
          "kit triage docker ghcr.io/example-owner/example-image",
        ],
      ],
    ],
    [
      "`podman pull example-image:1.2`",
      [["podman pull", "example-image:1.2", true, "kit triage docker example-image:1.2"]],
    ],
    [
      `\`docker run --rm example-image@${DIGEST}\``,
      [
        [
          "docker run (runs it)",
          `example-image@${DIGEST}`,
          false,
          `kit triage docker example-image@${DIGEST}`,
        ],
      ],
    ],
  ];
  for (const [text, want] of cases) it(`reads ${text}`, () => assert.deepEqual(all(text), want));

  it("does not read a local flake, a build, or a container command that installs nothing", () => {
    for (const text of [
      "`nix run .#dev`",
      "`nix develop`",
      "`nix build github:example-owner/example-tool`",
      "`nix-env -q`",
      "`docker ps`",
      "`docker build -t example-image .`",
    ])
      assert.deepEqual(promptAsksOf(text), [], text);
  });

  it("renders an unpinned image with its triage step", () => {
    assert.equal(
      renderPromptAsk(promptAsksOf("`docker pull example-image`")[0]),
      "line 1 package example-image (unpinned) via docker pull; before it: `kit triage docker example-image`",
    );
  });
});
