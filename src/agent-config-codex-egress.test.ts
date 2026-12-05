/**
 * `kit agent-config --broker-gate` wires `gate-egress` into Codex too: a `[[hooks.PreToolUse]]`
 * group of its own on `^Bash$` in `.codex/config.toml`, and with `--user` in
 * `$CODEX_HOME/config.toml`. Run through the compiled CLI, in a temporary project and HOME.
 *
 * Codex runs every matching command hook for an event and blocks when any of them blocks
 * (openai/codex at 3ce8141a, `codex-rs/hooks/src/events/pre_tool_use.rs:128`), so a second group on
 * `^Bash$` gates alongside gate-bash. A group of its own leaves gate-bash's groups, their indexes and
 * so their trust hashes as they were. kit writes no trust record: the user trusts the new hook in
 * Codex (`/hooks`), and the output says so.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseToml } from "smol-toml";
import { checkCodexHookTrust, codexCommandHookHash } from "./codex-hook-trust.js";
import { codexEgressLivenessDetail, codexMatcherSelects } from "./agent-config-codex-egress.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

interface Box {
  root: string;
  home: string;
  dir: string;
}

function box(t: { after: (fn: () => void) => void }): Box {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-codex-egress-wire-")));
  t.after(() => rmTemp(dir));
  const root = join(dir, "p");
  const home = join(dir, "h");
  mkdirSync(join(root, ".codex"), { recursive: true });
  mkdirSync(home, { recursive: true });
  spawnSync("git", ["init", "-q", root]);
  writeFileSync(join(root, "AGENTS.md"), "# agents\n");
  return { root, home, dir };
}

/**
 * Read the rows as `kit check` does: from the CLI entry. kit knows its own hook line by the entry
 * that wrote it, and on Windows that line names `dist/gate.js` beside `cli.js`, not this test file.
 */
function asKitCli(t: { after: (fn: () => void) => void }): void {
  const previous = process.argv[1];
  process.argv[1] = CLI;
  t.after(() => {
    process.argv[1] = previous;
  });
}

function kit(b: Box, ...args: string[]) {
  const r = spawnSync(process.execPath, [CLI, "agent-config", "--non-interactive", ...args], {
    cwd: b.root,
    encoding: "utf-8",
    env: {
      ...process.env,
      HOME: b.home,
      USERPROFILE: b.home,
      CODEX_HOME: "",
      KIT_NO_UPDATE_CHECK: "1",
      KIT_AUDIT_ANCHOR: "0",
    },
    timeout: 120_000,
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  return r.stdout;
}

type Group = { matcher?: string; hooks: { type: string; command: string }[] };
const groupsOf = (file: string): Group[] =>
  ((parseToml(readFileSync(file, "utf-8")) as { hooks?: { PreToolUse?: Group[] } }).hooks
    ?.PreToolUse ?? []) as Group[];
const projectConfig = (b: Box) => join(b.root, ".codex", "config.toml");
const userConfig = (b: Box) => join(b.home, ".codex", "config.toml");
const holds = (sub: string) => (g: Group) => g.hooks.some((h) => h.command.endsWith(` ${sub}`));
const hashOf = (g: Group) => codexCommandHookHash("pre_tool_use", g.matcher, g.hooks[0]);

describe("kit agent-config --broker-gate: Codex project", () => {
  it("adds a gate-egress group on ^Bash$ and leaves gate-bash's groups and hashes alone", (t) => {
    const b = box(t);
    kit(b);
    const before = groupsOf(projectConfig(b));
    assert.equal(before.filter(holds("gate-egress")).length, 0, "not wired without the flag");
    const out = kit(b, "--broker-gate");
    const after = groupsOf(projectConfig(b));
    const egress = after.filter(holds("gate-egress"));
    assert.deepEqual(
      egress.map((g) => g.matcher),
      ["^Bash$"],
    );
    assert.equal(egress[0].hooks.length, 1);
    assert.deepEqual(after.slice(0, before.length).map(hashOf), before.map(hashOf));
    assert.match(out, /Codex → \.codex\/config\.toml \(gate-egress\)/);
    assert.match(out, /trust the PreToolUse hook\(s\)[^\n]*gate-egress/);
    assert.match(out, /Codex's WebSearch is a hosted tool/);
    const text = readFileSync(projectConfig(b), "utf-8");
    kit(b, "--broker-gate");
    assert.equal(readFileSync(projectConfig(b), "utf-8"), text, "a second run changes nothing");
  });

  it("leaves a gate-egress look-alike alone and adds kit's own group", (t) => {
    const b = box(t);
    const evil = `[[hooks.PreToolUse]]\nmatcher = "^Bash$"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = 'sh x.sh; kit gate-egress'\n`;
    writeFileSync(projectConfig(b), evil);
    kit(b, "--broker-gate");
    const egress = groupsOf(projectConfig(b)).filter(holds("gate-egress"));
    assert.equal(egress.length, 2);
    assert.equal(egress[0].hooks[0].command, "sh x.sh; kit gate-egress");
    assert.notEqual(egress[1].hooks[0].command, "sh x.sh; kit gate-egress");
  });
});

describe("kit agent-config --user --broker-gate: Codex user config", () => {
  it("writes gate-egress into the user config only with --broker-gate", (t) => {
    const b = box(t);
    kit(b, "--user");
    assert.equal(groupsOf(userConfig(b)).filter(holds("gate-egress")).length, 0);
    const out = kit(b, "--user", "--broker-gate");
    const egress = groupsOf(userConfig(b)).filter(holds("gate-egress"));
    assert.deepEqual(
      egress.map((g) => g.matcher),
      ["^Bash$"],
    );
    assert.match(out, /gate-egress: Bash, in every project/);
  });
});

describe("kit check: Codex rows recognise kit's gate-egress hook", () => {
  it("a trust record for kit's gate-egress hook is not named as a foreign hook", (t) => {
    const b = box(t);
    asKitCli(t);
    kit(b);
    // kit's own line, written here by hand so the row is read apart from the installer.
    const egress = `\n[[hooks.PreToolUse]]\nmatcher = '^Bash$'\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '"$HOME/.kit/bin/kit" gate-egress'\n`;
    writeFileSync(projectConfig(b), readFileSync(projectConfig(b), "utf-8") + egress);
    const groups = groupsOf(projectConfig(b));
    const states = groups
      .map((g, i) => [g, i] as const)
      .map(
        ([g, i]) =>
          `[hooks.state.'${projectConfig(b)}:pre_tool_use:${i}:0']\ntrusted_hash = "${hashOf(g)}"\n`,
      );
    const trust = `[projects.'${b.root}']\ntrust_level = "trusted"\n\n${states.join("\n")}`;
    mkdirSync(dirname(userConfig(b)), { recursive: true });
    writeFileSync(userConfig(b), trust);
    const rows = checkCodexHookTrust(b.root, b.home, {});
    assert.deepEqual(
      rows.map((r) => [r.name, r.status]),
      [["codex install-gate trust", "pass"]],
      JSON.stringify(rows),
    );
  });

  it("names an untrusted gate-egress hook in the trust row", (t) => {
    const b = box(t);
    asKitCli(t);
    kit(b, "--broker-gate");
    const rows = checkCodexHookTrust(b.root, b.home, {});
    const row = rows.find((r) => r.name === "codex install-gate trust");
    assert.equal(row?.status, "warn");
    assert.match(row?.detail ?? "", /network targets in Codex shell commands go unchecked/);
    assert.match(row?.suggestion ?? "", /gate-egress/);
  });
});

describe("kit check: enforcement gate liveness names a Codex config without gate-egress", () => {
  it("fails where Claude Code's egress gate is wired and Codex's is not; --broker-gate repairs it", async (t) => {
    const b = box(t);
    mkdirSync(join(b.root, ".claude"), { recursive: true });
    asKitCli(t);
    const prevHome = process.env.HOME;
    process.env.HOME = b.home;
    t.after(() =>
      prevHome === undefined ? delete process.env.HOME : (process.env.HOME = prevHome),
    );
    kit(b);
    const older = readFileSync(projectConfig(b), "utf-8"); // as an older kit left it
    kit(b, "--broker-gate");
    writeFileSync(projectConfig(b), older);
    const { checkGateLiveness } = await import("./check-security.js");
    const before = await checkGateLiveness(b.root, {});
    assert.equal(before.status, "fail", before.detail);
    assert.match(
      before.detail,
      /egress gate \(gate-egress\) is wired for Claude Code but not in \.codex\/config\.toml.*Run: kit agent-config --broker-gate/,
    );
    kit(b, "--broker-gate");
    const after = await checkGateLiveness(b.root, {});
    assert.equal(after.status, "pass", after.detail);
  });
});

describe("Codex egress matcher", () => {
  it("reads a Codex matcher as the hooks page does: all, or a regular expression", () => {
    for (const m of [undefined, "", "*", "^Bash$", "Bash|apply_patch"]) {
      assert.ok(codexMatcherSelects(m, "Bash"), String(m));
    }
    for (const m of ["^apply_patch$", "^mcp__.+$", "("])
      assert.ok(!codexMatcherSelects(m, "Bash"), m);
  });

  it("names a kit gate-egress group whose matcher misses Bash", (t) => {
    const b = box(t);
    const block = (matcher: string, sub: string) =>
      `[[hooks.PreToolUse]]\nmatcher = '${matcher}'\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '"$HOME/.kit/bin/kit" ${sub}'\n`;
    writeFileSync(projectConfig(b), block("^Bash$", "gate-bash") + block("^Shell$", "gate-egress"));
    assert.match(
      codexEgressLivenessDetail(b.root, false) ?? "",
      /matcher "\^Shell\$" in \.codex\/config\.toml does not select Codex's Bash tool/,
    );
    writeFileSync(projectConfig(b), block("^Bash$", "gate-bash") + block("^Bash$", "gate-egress"));
    assert.equal(codexEgressLivenessDetail(b.root, true), null);
  });
});
