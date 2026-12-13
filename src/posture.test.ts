/**
 * `kit posture` (kit-research `reporecon-vs-kit`): what this repository forbids today, from
 * `.kit.toml`, the signed profile scope, the gates each harness runs and the protected paths, each
 * item with its source and file. Read-only and deterministic.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { readPosture } from "./posture.js";
import { renderPosture } from "./commands/posture.js";
import { codexGateStatus } from "./codex-hook-trust.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

function fixture(t: { after: (fn: () => void) => void }, files: Record<string, string>) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-posture-")));
  const home = realpathSync(mkdtempSync(join(tmpdir(), "kit-posture-home-")));
  t.after(() => {
    rmTemp(root);
    rmTemp(home);
  });
  for (const [rel, text] of Object.entries(files)) {
    const path = join(root, ...rel.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return { root, home };
}

const KIT_TOML = `[policy]
untriaged_scripts = "deny"
agent_writes = { vercel = ["env-add"], stripe = [] }

[supply_chain]
min_release_age_days = 7
`;
const PROFILE = `version = 1
generated = "2026-12-01T00:00:00Z"

[scope]
egress = ["registry.npmjs.org", "api.github.com"]
secrets = ["NPM_TOKEN"]
`;
const CODEX = `[[hooks.PreToolUse]]\nmatcher = "^Bash$"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '"$HOME/.kit/bin/kit" gate-bash'\n`;
const PROTECTED = JSON.stringify({
  release: { exact: ["package.json"], prefix: [] },
  github: { exact: [], prefix: [".github/"] },
  secrets: { exact: [], prefix: [".env"] },
  permissions: { exact: [], prefix: [] },
});

const FILES = {
  ".kit.toml": KIT_TOML,
  ".kit-profile.toml": PROFILE,
  ".codex/config.toml": CODEX,
  ".github/kit-protected-paths.json": PROTECTED,
};

/** The runner's own config homes stay out of the CLI run. */
const NO_CONFIG_HOMES = { CLAUDE_CONFIG_DIR: "", CODEX_HOME: "" };

describe("kit posture", () => {
  it("lists each rule with its source, file and whether it is in force", async (t) => {
    const { root, home } = fixture(t, FILES);
    const report = await readPosture(root, home, {});
    assert.equal(report.schema, "kit-posture/1");
    assert.deepEqual(report.sources, {
      kit_toml: "present",
      profile: "unsigned",
      protected_paths: "present",
    });
    const byId = new Map(report.items.map((i) => [i.id, i]));
    assert.equal(byId.get("config.policy.untriaged_scripts")?.file, ".kit.toml");
    assert.match(byId.get("config.policy.agent_writes.stripe")!.forbids, /Every agent write/);
    assert.deepEqual(byId.get("config.policy.agent_writes.vercel")?.values, ["env-add"]);
    assert.match(byId.get("config.supply_chain.min_release_age_days")!.forbids, /7 day/);

    const egress = byId.get("profile.scope.egress")!;
    assert.equal(egress.source, "profile.scope");
    assert.equal(egress.file, ".kit-profile.toml");
    assert.deepEqual(egress.values, ["api.github.com", "registry.npmjs.org"]);
    assert.equal(egress.in_force, false, "an unsigned scope is listed, not in force");
    assert.match(egress.reason ?? "", /signature unsigned/);
    assert.deepEqual(byId.get("profile.scope.secrets")?.values, ["NPM_TOKEN"]);

    const codex = byId.get("gate.codex.gate-bash")!;
    assert.equal(codex.source, "gate:codex");
    assert.equal(codex.file, ".codex/config.toml");
    assert.equal(codex.in_force, false, "Codex has not trusted the project");

    assert.deepEqual(byId.get("protected-paths.release")?.values, ["package.json"]);
    assert.deepEqual(byId.get("protected-paths.github")?.values, [".github/*"]);
    assert.ok(!byId.has("protected-paths.permissions"), "a class with no paths is not listed");

    const ids = report.items.map((i) => i.id);
    assert.deepEqual(ids, [...ids].sort(), "items are sorted by id");
    for (const item of report.items) {
      assert.ok(item.source && item.file, `${item.id} names its source and file`);
      assert.ok(!item.file.includes(root), `${item.id} carries no absolute path`);
    }
  });

  it("is deterministic and read-only, through the CLI with --json", (t) => {
    const { root, home } = fixture(t, FILES);
    const run = () =>
      spawnSync(process.execPath, [CLI, "posture", "--json"], {
        cwd: root,
        encoding: "utf8",
        env: {
          ...process.env,
          HOME: home,
          USERPROFILE: home,
          KIT_NO_UPDATE_CHECK: "1",
          KIT_NO_DOWNLOAD: "1",
          NO_COLOR: "1",
          ...NO_CONFIG_HOMES,
        },
        timeout: 60_000,
      });
    const before = readdirSync(root, { recursive: true }).map(String).sort();
    const first = run();
    assert.equal(first.status, 0, first.stderr);
    const second = run();
    assert.equal(second.stdout, first.stdout, "the same files give the same JSON");
    assert.deepEqual(readdirSync(root, { recursive: true }).map(String).sort(), before);
    const report = JSON.parse(first.stdout) as { items: { id: string }[] };
    assert.ok(report.items.some((i) => i.id === "gate.codex.gate-bash"));
    assert.ok(!first.stdout.includes(root), "no absolute path in the JSON");
  });

  it("reports a repository with none of the sources as forbidding nothing", async (t) => {
    const { root, home } = fixture(t, {});
    const report = await readPosture(root, home, {});
    assert.deepEqual(report.sources, {
      kit_toml: "absent",
      profile: "absent",
      protected_paths: "absent",
    });
    assert.deepEqual(report.items, []);
  });
});

describe("kit posture with a moved config home", () => {
  // kit-research turnstone-vs-kit: a launcher that starts Claude Code with its own
  // CLAUDE_CONFIG_DIR (an empty settings.json) loads none of the gates in ~/.claude.
  it("does not count gates in ~/.claude as in force when CLAUDE_CONFIG_DIR points elsewhere", async (t) => {
    const { root, home } = fixture(t, {});
    const cli = join(home, "cli.js");
    writeFileSync(cli, "");
    const gates = (dir: string) => {
      mkdirSync(dir, { recursive: true });
      const hooks = ["gate-bash", "gate-env"].map((sub) => ({
        matcher: "Bash",
        hooks: [{ type: "command", command: `"${process.execPath}" "${cli}" ${sub}` }],
      }));
      writeFileSync(join(dir, "settings.json"), JSON.stringify({ hooks: { PreToolUse: hooks } }));
    };
    gates(join(home, ".claude"));
    const chat = join(home, "chat", "home");
    mkdirSync(chat, { recursive: true });
    writeFileSync(join(chat, "settings.json"), "{}");

    const plain = await readPosture(root, home, {});
    const plainBash = plain.items.find((i) => i.id === "gate.claude-code.gate-bash")!;
    assert.equal(plainBash.in_force, true, "without the variable the user gate is in force");
    assert.equal(plain.config_homes, undefined);

    const env = { CLAUDE_CONFIG_DIR: chat };
    const moved = await readPosture(root, home, env);
    for (const gate of ["gate-bash", "gate-env"]) {
      const item = moved.items.find((i) => i.id === `gate.claude-code.${gate}`)!;
      assert.equal(item.in_force, false, `${gate} in ~/.claude does not run`);
      assert.equal(item.file, "~/.claude/settings.json");
      assert.match(item.reason ?? "", /CLAUDE_CONFIG_DIR is set/);
    }
    assert.deepEqual(moved.config_homes, [
      {
        harness: "claude-code",
        variable: "CLAUDE_CONFIG_DIR",
        default: "~/.claude",
        kit_gates: [],
      },
    ]);
    const text = renderPosture(moved, env);
    assert.ok(
      text.includes(
        `Claude Code config home is ${chat} (CLAUDE_CONFIG_DIR), not ~/.claude: kit's user-level gates are not installed there`,
      ),
      text,
    );
    assert.ok(!JSON.stringify(moved).includes(chat), "no absolute path in the JSON");

    gates(chat);
    const installed = await readPosture(root, home, env);
    const bash = installed.items.find((i) => i.id === "gate.claude-code.gate-bash")!;
    assert.equal(bash.in_force, true, "gates in the config home in use run");
    assert.equal(bash.file, ".claude/settings.json, $CLAUDE_CONFIG_DIR/settings.json");
    assert.deepEqual(installed.config_homes?.[0]?.kit_gates, ["gate-bash", "gate-env"]);
  });
});

describe("kit posture with CODEX_HOME, or a variable naming the default", () => {
  it("reads Codex trust from CODEX_HOME and says when it is not ~/.codex", async (t) => {
    const { root, home } = fixture(t, { ".codex/config.toml": CODEX });
    const status = codexGateStatus(root, home, {})!;
    const key = `${join(root, ".codex", "config.toml")}:pre_tool_use:0:0`;
    mkdirSync(join(home, ".codex"), { recursive: true });
    writeFileSync(
      join(home, ".codex", "config.toml"),
      `[projects.'${root}']\ntrust_level = "trusted"\n\n[hooks.state.'${key}']\ntrusted_hash = "${status.hooks[0]!.hash}"\n`,
    );
    const trusted = await readPosture(root, home, {});
    assert.equal(trusted.items.find((i) => i.id === "gate.codex.gate-bash")?.in_force, true);

    const chat = join(home, "chat", "codex");
    mkdirSync(chat, { recursive: true });
    writeFileSync(join(chat, "config.toml"), "");
    const env = { CODEX_HOME: chat };
    const moved = await readPosture(root, home, env);
    assert.equal(moved.items.find((i) => i.id === "gate.codex.gate-bash")?.in_force, false);
    assert.deepEqual(moved.config_homes, [
      { harness: "codex", variable: "CODEX_HOME", default: "~/.codex", kit_gates: [] },
    ]);
    assert.match(
      renderPosture(moved, env),
      /Codex config home is .* \(CODEX_HOME\), not ~\/\.codex: kit's user-level gates are not installed there/,
    );
  });

  it("prints no config-home line when the variable names the default home", async (t) => {
    const { root, home } = fixture(t, {});
    mkdirSync(join(home, ".claude"), { recursive: true });
    mkdirSync(join(home, ".codex"), { recursive: true });
    const env = { CLAUDE_CONFIG_DIR: join(home, ".claude"), CODEX_HOME: join(home, ".codex") };
    assert.equal((await readPosture(root, home, env)).config_homes, undefined);
  });
});
