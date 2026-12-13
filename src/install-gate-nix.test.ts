/**
 * Nix installs through the install gate (kit-research `magpie-vs-kit`, Plan 5): a GitHub flake is
 * triaged as its repository, a source kit cannot read is refused, nixpkgs gets a note. The CLI
 * suite drives the compiled `kit gate-bash` with Claude Code and Codex payloads (string and argv);
 * only the external triage is replaced. Every name is a shape-only placeholder.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseInstallCommand } from "./install-gate.js";
import { nixSource } from "./install-gate-nix.js";

describe("nixSource: where a flake reference comes from", () => {
  const cases: Array<[string, unknown]> = [
    ["github:ex/tool", { ref: "github:ex/tool" }],
    ["github:ex/tool/v1.2.3#cli", { ref: "github:ex/tool" }],
    ["github:ex/tool?dir=sub", { ref: "github:ex/tool" }],
    ["git+https://github.com/ex/tool.git?ref=main", { ref: "github:ex/tool" }],
    ["git+ssh://git@github.com/ex/tool", { ref: "github:ex/tool" }],
    ["https://github.com/ex/tool/archive/main.tar.gz", { ref: "github:ex/tool" }],
    ["nixpkgs#hello", { nixpkgs: "nixpkgs#hello" }],
    ["nixpkgs/nixos-24.05#hello", { nixpkgs: "nixpkgs/nixos-24.05#hello" }],
    [
      "github:NixOS/nixpkgs/nixos-unstable#hello",
      { nixpkgs: "github:NixOS/nixpkgs/nixos-unstable#hello" },
    ],
    [".#dev", { local: true }],
    ["./tools/flake", { local: true }],
    ["path:/srv/flake", { local: true }],
    ["/nix/store/0000-example", { local: true }],
    ["gitlab:ex/tool", { unverifiable: "nix-source:gitlab:ex/tool" }],
    [
      "git+https://git.example.com/tool",
      { unverifiable: "nix-source:git+https://git.example.com/tool" },
    ],
    [
      "github:ex/tool?host=git.example.com",
      { unverifiable: "nix-source:github:ex/tool?host=git.example.com" },
    ],
    ["ex-registry#tool", { unverifiable: "nix-source:ex-registry#tool" }],
    ["github:$OWNER/tool", { unverifiable: "nix-source:github:$OWNER/tool" }],
  ];
  for (const [word, want] of cases) it(word, () => assert.deepEqual(nixSource(word), want));
});

describe("parseInstallCommand: nix commands", () => {
  const refs: Array<[string, string[]]> = [
    ["nix profile install github:ex/tool", ["github:ex/tool"]],
    ["nix profile add github:ex/tool#cli", ["github:ex/tool"]],
    [
      "nix --extra-experimental-features 'nix-command flakes' profile install github:ex/tool",
      ["github:ex/tool"],
    ],
    ["nix run github:ex/tool -- --flag github:other/thing", ["github:ex/tool"]],
    ["nix run github:ex/tool github:other/arg", ["github:ex/tool"]],
    ["nix shell github:ex/a github:ex/b", ["github:ex/a", "github:ex/b"]],
    ["nix develop github:ex/tool", ["github:ex/tool"]],
    ["nix-env -if https://github.com/ex/tool/archive/main.tar.gz", ["github:ex/tool"]],
    ["nix-env -i -f https://github.com/ex/tool/archive/main.tar.gz -A cli", ["github:ex/tool"]],
    ["sudo nix profile install github:ex/tool", ["github:ex/tool"]],
    ["sh -c 'nix run github:ex/tool'", ["github:ex/tool"]],
    ["nix run nixpkgs#hello --override-input nixpkgs github:ex/fork", ["github:ex/fork"]],
  ];
  for (const [command, want] of refs) {
    it(`triages ${command}`, () => {
      const probe = parseInstallCommand(command);
      assert.equal(probe.isInstall, true);
      assert.deepEqual(probe.refs, want);
      assert.deepEqual(probe.unverifiable, []);
    });
  }

  const refusedCases: Array<[string, string]> = [
    ["nix profile install gitlab:ex/tool", "nix-source:gitlab:ex/tool"],
    ["nix run ex-registry", "nix-source:ex-registry"],
    ["nix profile install --expr 'import ./x.nix'", "nix-source:--expr"],
    ["nix-env -i -E 'f: f'", "nix-source:--expr"],
    ["nix-env -if https://example.com/tool.tar.gz", "nix-source:https://example.com/tool.tar.gz"],
  ];
  for (const [command, want] of refusedCases) {
    it(`refuses ${command}`, () => {
      const probe = parseInstallCommand(command);
      assert.equal(probe.isInstall, true);
      assert.deepEqual(probe.unverifiable, [want]);
    });
  }
});

describe("parseInstallCommand: nix commands that note or pass", () => {
  const noted: Array<[string, string]> = [
    ["nix profile install nixpkgs#hello", "nixpkgs#hello (via nix profile install)"],
    ["nix shell nixpkgs#a nixpkgs#b", "nixpkgs#a, nixpkgs#b (via nix shell)"],
    ["nix-env -iA nixpkgs.hello", "nixpkgs.hello (via nix-env -i)"],
    ["nix-env -i hello", "hello (via nix-env -i)"],
    ["nix-env --install -A nixpkgs.hello", "nixpkgs.hello (via nix-env -i)"],
    ["nix-env -f '<nixpkgs>' -iA hello", "<nixpkgs> (via nix-env -i)"],
  ];
  for (const [command, want] of noted) {
    it(`notes ${command}`, () => {
      const probe = parseInstallCommand(command);
      assert.equal(probe.isInstall, false);
      assert.deepEqual(probe.refs, []);
      assert.equal(probe.notes.length, 1);
      assert.ok(probe.notes[0].startsWith("nixpkgs package, not triaged"), probe.notes[0]);
      assert.ok(probe.notes[0].endsWith(want), probe.notes[0]);
    });
  }

  for (const command of [
    "nix run",
    "nix run .#dev",
    "nix develop",
    "nix profile install ./flake",
    "nix build github:ex/tool",
    "nix flake update",
    "nix-env -q",
    "nix-env -e hello",
    "nix-env -I nixpkgs=/srv/nixpkgs -q",
    "nix-env -if ./default.nix",
  ]) {
    it(`passes silently: ${command}`, () => {
      const probe = parseInstallCommand(command);
      assert.equal(probe.isInstall, false);
      assert.deepEqual(probe.refs, []);
      assert.deepEqual(probe.unverifiable, []);
      assert.deepEqual(probe.notes, []);
    });
  }

  it("reads the command `nix shell … -c` runs", () => {
    const probe = parseInstallCommand("nix shell nixpkgs#nodejs -c npx -y example-pkg");
    assert.deepEqual(probe.refs, ["npm:example-pkg"]);
  });
});

const cli = fileURLToPath(new URL("./cli.js", import.meta.url));
const triage = new URL("./triage.js", import.meta.url).href;

let cwd = "";
let preload = "";
before(() => {
  cwd = mkdtempSync(join(tmpdir(), "kit-gate-nix-"));
  preload = join(cwd, "triage-fixture.mjs");
  // Only the external triage is replaced; `held-*` repositories do not pass it.
  writeFileSync(
    preload,
    `import { mock } from "node:test";
const original = await import(${JSON.stringify(triage)});
mock.module(${JSON.stringify(triage)}, {
namedExports: {
  ...original,
  runTriage: async (type, target) => {
    process.stderr.write("FIXTURE_TRIAGE " + type + ":" + target + "\\n");
    const passed = !target.includes("/held-");
    return { type, target, passed, output: passed ? "TRIAGE PASSED" : "x CRITICAL: repository is 1 day old" };
  },
},
});
`,
  );
});
after(() => rmSync(cwd, { recursive: true, force: true }));

function gate(input: unknown) {
  const result = spawnSync(
    process.execPath,
    ["--experimental-test-module-mocks", "--import", pathToFileURL(preload).href, cli, "gate-bash"],
    {
      cwd,
      input: JSON.stringify(input),
      encoding: "utf8",
      timeout: 30_000,
      env: {
        ...process.env,
        HOME: cwd,
        USERPROFILE: cwd,
        KIT_NO_DOWNLOAD: "1",
        KIT_HIDE_HOOK_SKIP_BANNER: "1",
        KIT_AUDIT_ANCHOR: "0",
        KIT_NO_UPDATE_CHECK: "1",
        KIT_NON_INTERACTIVE: "1",
      },
    },
  );
  assert.ifError(result.error);
  return result;
}

/** The same command as Claude Code's string, Codex's string, and Codex's `bash -lc` argv. */
function shapes(command: string): Array<[string, unknown]> {
  const claude = { tool_name: "Bash", tool_input: { command } };
  return [
    ["Claude Code", claude],
    ["Codex string", { hook_event_name: "PreToolUse", ...claude }],
    [
      "Codex argv",
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: ["bash", "-lc", command] },
      },
    ],
  ];
}

describe("kit gate-bash on nix flakes from GitHub (Claude Code and Codex payloads)", () => {
  it("triages a GitHub flake as its repository and allows it when triage passes", () => {
    for (const [harness, input] of shapes("nix profile install github:ex/tool")) {
      const r = gate(input);
      assert.equal(r.status, 0, `${harness}: ${r.stderr}`);
      assert.match(r.stderr, /FIXTURE_TRIAGE repo:https:\/\/github\.com\/ex\/tool/, harness);
    }
  });

  it("refuses a GitHub flake whose repository triage does not pass", () => {
    for (const [harness, input] of shapes("nix run github:ex/held-tool")) {
      const r = gate(input);
      assert.equal(r.status, 2, `${harness}: ${r.stderr}`);
      assert.match(
        r.stderr,
        /triage did not pass \(repo https:\/\/github\.com\/ex\/held-tool\)/,
        harness,
      );
    }
  });
});

describe("kit gate-bash on nix sources it cannot triage (Claude Code and Codex payloads)", () => {
  it("refuses a source kit cannot read, with the next step", () => {
    for (const [harness, input] of shapes("nix profile install gitlab:ex/tool")) {
      const r = gate(input);
      assert.equal(r.status, 2, `${harness}: ${r.stderr}`);
      assert.match(r.stderr, /UNVERIFIED SOURCE: gitlab:ex\/tool/, harness);
      assert.match(r.stderr, /`github:owner\/repo`/, harness);
      assert.doesNotMatch(r.stderr, /FIXTURE_TRIAGE/, harness);
    }
  });

  it("allows nixpkgs with a note and no triage", () => {
    for (const [harness, input] of shapes("nix-env -iA nixpkgs.hello")) {
      const r = gate(input);
      assert.equal(r.status, 0, `${harness}: ${r.stderr}`);
      assert.match(
        r.stderr,
        /note: nixpkgs package, not triaged .*nixpkgs\.hello \(via nix-env -i\)/,
        harness,
      );
      assert.doesNotMatch(r.stderr, /FIXTURE_TRIAGE/, harness);
    }
  });

  it("reads a Codex argv that is the nix command itself", () => {
    const r = gate({
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: ["nix", "run", "github:ex/held-tool"] },
    });
    assert.equal(r.status, 2, r.stderr);
  });
});
