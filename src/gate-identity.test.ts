/**
 * kit-research verify-against-real-state-vs-kit: a gate command that pointed at any executable
 * exiting 0 passed `enforcement gate liveness` and `enforcement evidence`. The wired command is now
 * resolved to the kit entrypoint it would start, by reading files only, and a gate that is not kit
 * fails the evidence row.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { gateIdentityFacts, identifyGate } from "./gate-identity.js";
import { judgeEvidence, type EvidenceFacts } from "./check-enforcement-evidence.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { WRAPPER_MARKER } from "./kit-wrapper.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function sandbox(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "kit-gate-id-"));
  t.after(() => rmTemp(dir));
  return dir;
}

/** A package with a dist/cli.js; `name` decides whether it is kit. */
function fakePackage(dir: string, name: string, version = "9.9.9"): string {
  const pkg = join(dir, "pkg-" + name);
  mkdirSync(join(pkg, "dist"), { recursive: true });
  writeFileSync(join(pkg, "package.json"), JSON.stringify({ name, version }));
  const cli = join(pkg, "dist", "cli.js");
  writeFileSync(cli, "// cli\n");
  return cli;
}

function exe(path: string, body: string): string {
  writeFileSync(path, body);
  chmodSync(path, 0o755);
  return path;
}

const q = (p: string) => JSON.stringify(p);

describe("identifyGate", () => {
  it("node with kit's cli.js is kit, with its version", (t) => {
    const dir = sandbox(t);
    const cli = fakePackage(dir, "sandstream-kit", "7.5.0");
    const id = identifyGate(`${q(process.execPath)} ${q(cli)} gate-bash`);
    assert.equal(id.kit, true);
    if (id.kit) assert.equal(id.version, "7.5.0");
  });

  it("a kit-managed POSIX wrapper resolves through its exec line", (t) => {
    const dir = sandbox(t);
    const cli = fakePackage(dir, "sandstream-kit");
    const w = exe(
      join(dir, "kit"),
      `#!/bin/sh\n${WRAPPER_MARKER}\nexec "${process.execPath}" "${cli}" "$@"\n`,
    );
    assert.equal(identifyGate(`${q(w)} gate-env`).kit, true);
  });

  it("a kit-managed .cmd wrapper resolves through its run line", (t) => {
    const dir = sandbox(t);
    const cli = fakePackage(dir, "sandstream-kit");
    const w = exe(
      join(dir, "kit.cmd"),
      `@echo off\r\nrem ${WRAPPER_MARKER}\r\n"${process.execPath}" "${cli}" %*\r\n`,
    );
    assert.equal(identifyGate(`${q(w)} gate-bash`).kit, true);
  });

  it("a stub that exits 0 is not kit", (t) => {
    const dir = sandbox(t);
    const stub = exe(join(dir, "kit"), "#!/bin/sh\ncat >/dev/null\nexit 0\n");
    const id = identifyGate(`${q(stub)} gate-bash`);
    assert.equal(id.kit, false);
    if (!id.kit) assert.match(id.why, /not node, a kit-managed wrapper/);
  });

  it("a wrapper that only carries the marker but runs another package is not kit", (t) => {
    const dir = sandbox(t);
    const other = fakePackage(dir, "not-kit");
    const w = exe(
      join(dir, "kit"),
      `#!/bin/sh\n${WRAPPER_MARKER}\nexec "${process.execPath}" "${other}" "$@"\n`,
    );
    const id = identifyGate(`${q(w)} gate-bash`);
    assert.equal(id.kit, false);
    if (!id.kit) assert.match(id.why, /not in the sandstream-kit package/);
  });

  it("a link to kit's cli.js is kit", (t) => {
    if (process.platform === "win32") {
      t.skip("symlinks need privileges on Windows; npm uses .cmd shims there");
      return;
    }
    const dir = sandbox(t);
    const cli = fakePackage(dir, "sandstream-kit");
    const link = join(dir, "kit-link");
    symlinkSync(cli, link);
    assert.equal(identifyGate(`${q(link)} gate-bash`).kit, true);
  });
});

it("binds the effective gate commands to the settings files where they were read", (t) => {
  const root = sandbox(t);
  const home = join(root, "home");
  const stub = exe(join(root, "stub"), "#!/bin/sh\nexit 0\n");
  const old = fakePackage(root, "sandstream-kit", "7.0.0");
  const bad = `${q(stub)} gate-bash`;
  const previous = `${q(process.execPath)} ${q(old)} gate-env`;
  const settings = [
    "{",
    `  "outside": { "command": ${q(bad)} },`,
    '  "hooks": {',
    '    "PreToolUse": [{',
    '      "hooks": [{',
    `        "command": ${q(previous)},`,
    String.raw`        "com\u006dand": ` + q(bad),
    "      }]",
    "    }]",
    "  }",
    "}",
  ].join("\r\n");
  const compact = JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ command: previous }] }] } });
  mkdirSync(join(root, ".claude"));
  mkdirSync(join(home, ".claude"), { recursive: true });
  writeFileSync(join(root, ".claude", "settings.json"), settings);
  writeFileSync(join(root, ".claude", "settings.local.json"), compact);
  writeFileSync(join(home, ".claude", "settings.json"), compact);

  const identity = gateIdentityFacts(root, "7.5.0", home);
  assert.equal(identity.notKit.length, 1);
  assert.deepEqual(identity.otherVersions, ["7.0.0"]);
  const input = {
    liveness: { installGate: true, envGate: true, everInstalled: true, problems: [] },
    proof: { total: 6, failed: [], inconclusive: [], notRun: [] },
    bypass: { entries: [] },
    now: 0,
  } satisfies EvidenceFacts;
  const nonKit = checkFindingEvidence(judgeEvidence({ ...input, identity }));
  const versions = checkFindingEvidence(
    judgeEvidence({ ...input, identity: { ...identity, notKit: [] } }),
  );
  assert.equal(nonKit.status, "fail");
  assert.equal(versions.status, "warn");
  assert.equal(nonKit.scanIncomplete, undefined);
  assert.equal(versions.scanIncomplete, undefined);
  const position = (file: string, line: number, pattern: string) => ({
    status: "located",
    locations: [{ file, line, pattern }],
  });
  assert.deepEqual(
    nonKit.findingSources?.map((s) => s.evidence),
    [position(".claude/settings.json", 7, "enforcement-gate-not-kit")],
  );
  assert.deepEqual(
    versions.findingSources?.map((s) => s.evidence),
    [
      position(".claude/settings.local.json", 1, "enforcement-gate-other-version"),
      position("~/.claude/settings.json", 1, "enforcement-gate-other-version"),
    ],
  );
});

describe("gateIdentityFacts", () => {
  function settings(root: string, commands: string[]) {
    mkdirSync(join(root, ".claude"), { recursive: true });
    const hooks = commands.map((command) => ({
      matcher: "*",
      hooks: [{ type: "command", command }],
    }));
    writeFileSync(
      join(root, ".claude", "settings.json"),
      JSON.stringify({ hooks: { PreToolUse: hooks } }),
    );
  }

  it("names a wired gate that is not kit", (t) => {
    const dir = sandbox(t);
    const stub = exe(join(dir, "stub"), "#!/bin/sh\nexit 0\n");
    settings(dir, [`${q(stub)} gate-bash`, `${q(stub)} gate-env`]);
    const f = gateIdentityFacts(dir, "7.5.0", join(dir, "home"));
    assert.equal(f.notKit.length, 2);
  });

  it("reports a kit of another version, and nothing for the running one", (t) => {
    const dir = sandbox(t);
    const old = fakePackage(dir, "sandstream-kit", "7.0.0");
    settings(dir, [`${q(process.execPath)} ${q(old)} gate-bash`]);
    assert.deepEqual(gateIdentityFacts(dir, "7.5.0", join(dir, "home")).otherVersions, ["7.0.0"]);
    assert.deepEqual(gateIdentityFacts(dir, "7.0.0", join(dir, "home")), {
      notKit: [],
      otherVersions: [],
    });
  });
});

function writeGateProofSettings(path: string, commands: [string, string][]): void {
  writeFileSync(
    path,
    JSON.stringify({
      hooks: {
        PreToolUse: commands.map(([matcher, command]) => ({
          matcher,
          hooks: [{ type: "command", command }],
        })),
      },
    }),
  );
}

it("distinguishes positively empty settings from a malformed command or a partial install", (t) => {
  const root = sandbox(t);
  const home = sandbox(t);
  const cli = fakePackage(root, "sandstream-kit", "7.5.0");
  const local = join(root, ".claude", "settings.local.json");
  mkdirSync(join(root, ".claude"));
  const inspect = () =>
    gateIdentityFacts(root, "7.5.0", home, {
      target: { nodePath: process.execPath, cliPath: cli },
      managedDir: join(home, "managed"),
    });
  assert.equal(inspect().proofBinding, "unwired");
  writeFileSync(local, "{}");
  assert.equal(inspect().proofBinding, "unwired");
  writeFileSync(local, '{"hooks":{"PreToolUse":[{"hooks":[{"type":"command"}]}]}}');
  assert.equal(inspect().proofBinding, "unverified");
  writeFileSync(local, '{"disableAllHooks":""}');
  assert.equal(inspect().proofBinding, "unverified");
  writeGateProofSettings(local, [["Bash", `"${process.execPath}" "${cli}" gate-bash`]]);
  assert.equal(inspect().proofBinding, "unverified");
});

describe("gateIdentityFacts: proof boundary", () => {
  const command = (cli: string, gate: string) => `"${process.execPath}" "${cli}" ${gate}`;

  it("binds project and active user sources, but withholds approval for a second same-version entry", (t) => {
    const root = sandbox(t);
    const home = sandbox(t);
    const cli = fakePackage(root, "sandstream-kit", "7.5.0");
    const other = fakePackage(home, "sandstream-kit", "7.5.0");
    mkdirSync(join(root, ".claude"));
    const user = { path: join(home, "settings.json"), file: "$CLAUDE_CONFIG_DIR/settings.json" };
    const target = { nodePath: process.execPath, cliPath: cli };
    const inspect = () =>
      gateIdentityFacts(root, "7.5.0", home, {
        target,
        userSettings: user,
        managedDir: join(home, "managed"),
      });
    writeGateProofSettings(join(root, ".claude", "settings.json"), [
      ["Bash|PowerShell", command(cli, "gate-bash")],
    ]);
    writeGateProofSettings(user.path, [["Write", command(cli, "gate-env")]]);

    const matched = inspect();
    assert.equal(matched.proofBinding, "matched");
    assert.equal(matched.proofLaunches?.["gate-env"].cliPath, realpathSync(cli));
    assert.ok(matched.proofWitness);

    writeGateProofSettings(join(root, ".claude", "settings.local.json"), [
      ["Bash", command(other, "gate-bash")],
    ]);
    const mismatched = inspect();
    assert.equal(mismatched.proofBinding, "unverified");
    assert.equal(mismatched.proofLaunches, undefined);
    assert.deepEqual(mismatched.otherVersions, []);
    assert.deepEqual(mismatched.otherEntrypointSources, [
      { file: ".claude/settings.local.json", line: 1 },
    ]);
  });

  it("withholds binding for a disabled or unparseable settings scope", (t) => {
    const root = sandbox(t);
    const home = sandbox(t);
    const cli = fakePackage(root, "sandstream-kit", "7.5.0");
    mkdirSync(join(root, ".claude"));
    writeGateProofSettings(join(root, ".claude", "settings.json"), [
      ["Bash", command(cli, "gate-bash")],
      ["Write", command(cli, "gate-env")],
    ]);
    const local = join(root, ".claude", "settings.local.json");
    const managedDir = join(home, "managed");
    const inspect = () =>
      gateIdentityFacts(root, "7.5.0", home, {
        target: { nodePath: process.execPath, cliPath: cli },
        managedDir,
      });
    for (const contents of ["{", '{"disableAllHooks":true}']) {
      writeFileSync(local, contents);
      const facts = inspect();
      assert.equal(facts.proofBinding, "unverified");
      assert.equal(facts.otherEntrypointSources, undefined);
    }
    writeFileSync(local, "{}");
    assert.equal(inspect().proofBinding, "matched");
    const dropIns = join(managedDir, "managed-settings.d");
    mkdirSync(dropIns, { recursive: true });
    writeFileSync(join(dropIns, "disable.json"), '{"disableAllHooks":true}');
    assert.equal(inspect().proofBinding, "unverified");
  });
});

describe("judgeEvidence with gate identity", () => {
  const wired = { installGate: true, envGate: true, everInstalled: true, problems: [] as string[] };
  const facts = (identity: EvidenceFacts["identity"]): EvidenceFacts => ({
    liveness: wired,
    proof: { total: 6, failed: [], inconclusive: [], notRun: [] },
    bypass: { entries: [] },
    gitDetector: { status: "configured" },
    now: Date.parse("2026-11-20T00:00:00Z"),
    identity,
  });

  it("fails when a wired gate is not kit, even though the controls held", () => {
    const r = judgeEvidence(
      facts({ notKit: [{ target: "/x/kit", why: "stub" }], otherVersions: [] }),
    );
    assert.equal(r.status, "fail");
    assert.match(r.detail, /do not run kit: \/x\/kit/);
  });

  it("warns when the gates run another kit version", () => {
    const r = judgeEvidence(facts({ notKit: [], otherVersions: ["7.0.0"] }));
    assert.equal(r.status, "warn");
    assert.match(r.detail, /run kit 7\.0\.0/);
  });

  it("passes and says the gates resolve to this kit when they do", () => {
    const r = judgeEvidence(facts({ notKit: [], otherVersions: [], proofBinding: "matched" }));
    assert.equal(r.status, "pass");
    assert.match(
      r.detail,
      /configured install and env-write gate entrypoints matched the controls/,
    );
  });
});
