/**
 * `kit agent-config --user` writes the gates into `<home>/.claude/settings.json`. Every test uses
 * its own temporary home, passed in, so the real ~/.claude is never read or written.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describeUserGates, installUserGates, userFloorCoverage } from "./agent-config-user.js";
import { userGateCommands, userSettingsPath } from "./gate-liveness-user.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { MCP_GATE_MATCHER } from "./agent-config-mcp-gate.js";
import { ORCHESTRATION_MCP_MATCHER } from "./orchestration-mcp-tools.js";

type Settings = {
  permissions?: { allow?: string[]; deny?: string[] };
  sandbox?: { enabled?: boolean; filesystem?: { denyRead?: string[] } };
  hooks?: { PreToolUse?: { matcher?: string; hooks: { command: string; onFailure?: string }[] }[] };
  [k: string]: unknown;
};

function withHome(fn: (home: string) => Promise<void>): () => Promise<void> {
  return async () => {
    const home = mkdtempSync(join(tmpdir(), "kit-agent-user-"));
    try {
      await fn(home);
    } finally {
      rmTemp(home);
    }
  };
}

const read = (home: string) =>
  JSON.parse(readFileSync(userSettingsPath(home), "utf-8")) as Settings;

describe("installUserGates", () => {
  it(
    "creates ~/.claude/settings.json with both gates, failing closed",
    withHome(async (home) => {
      const r = await installUserGates(home);
      assert.equal(r.action, "created", r.detail);
      assert.equal(r.backup, undefined, "nothing to back up");
      const pre = read(home).hooks?.PreToolUse ?? [];
      assert.deepEqual(
        pre.map((g) => g.matcher),
        ["Bash|PowerShell", ORCHESTRATION_MCP_MATCHER, MCP_GATE_MATCHER, "Write|Edit|NotebookEdit"],
      );
      for (const g of pre) assert.equal(g.hooks[0].onFailure, "block");
      assert.equal(userGateCommands(home).length, 4);
    }),
  );

  it(
    "merges into existing settings without dropping a key, and keeps the file as it was",
    withHome(async (home) => {
      mkdirSync(join(home, ".claude"));
      const original = {
        model: "opus",
        permissions: { allow: ["Bash(ls:*)"] },
        statusLine: { type: "command", command: "echo hi" },
        hooks: {
          PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "/opt/mine.sh" }] }],
          Stop: [{ hooks: [{ type: "command", command: "/opt/stop.sh" }] }],
        },
      };
      const text = JSON.stringify(original, null, 2);
      writeFileSync(userSettingsPath(home), text);
      const r = await installUserGates(home);
      assert.equal(r.action, "updated", r.detail);
      const after = read(home);
      assert.equal(after.model, "opus");
      assert.deepEqual(
        (after.permissions as { allow?: string[] }).allow,
        original.permissions.allow,
      );
      assert.deepEqual(after.statusLine, original.statusLine);
      assert.deepEqual(after.hooks?.["Stop" as "PreToolUse"], original.hooks.Stop);
      const commands = (after.hooks?.PreToolUse ?? []).flatMap((g) =>
        g.hooks.map((h) => h.command),
      );
      assert.ok(commands.includes("/opt/mine.sh"), "the user's own PreToolUse hook stays");
      assert.equal(userGateCommands(home).length, 4);
      assert.equal(r.backup, `${userSettingsPath(home)}.bak`);
      assert.equal(readFileSync(r.backup, "utf-8"), text);
    }),
  );

  it(
    "is unchanged on a second run",
    withHome(async (home) => {
      await installUserGates(home);
      const first = readFileSync(userSettingsPath(home), "utf-8");
      const r = await installUserGates(home);
      assert.equal(r.action, "unchanged", r.detail);
      assert.equal(readFileSync(userSettingsPath(home), "utf-8"), first);
      assert.equal(userGateCommands(home).length, 4, "no duplicate gate entries");
    }),
  );
});

/** The ten `Read(...)` rules `kit agent-config` writes per project, in the order it writes them. */
const READ_FLOOR = [
  "Read(~/.ssh/**)",
  "Read(~/.aws/**)",
  "Read(~/.gnupg/**)",
  "Read(~/.config/gcloud/**)",
  "Read(~/.azure/**)",
  "Read(~/.kube/config)",
  "Read(~/.kit/identity.key)",
  "Read(.env)",
  "Read(.env.*)",
  "Read(!.env.example)",
];
const DENY_READ = [
  "~/.ssh",
  "~/.aws",
  "~/.gnupg",
  "~/.config/gcloud",
  "~/.azure",
  "~/.kube/config",
];

describe("installUserGates: gate-egress with --broker-gate", () => {
  const egressGroups = (home: string) =>
    (read(home).hooks?.PreToolUse ?? []).filter((g) =>
      g.hooks.some((h) => h.command.endsWith(" gate-egress")),
    );

  it(
    "writes gate-egress on the project's matcher, failing closed, only when asked",
    withHome(async (home) => {
      const plain = await installUserGates(home);
      assert.equal(plain.action, "created", plain.detail);
      assert.deepEqual(egressGroups(home), [], "--user alone writes no gate-egress");
      const r = await installUserGates(home, process.platform, { egress: true });
      assert.equal(r.action, "updated", r.detail);
      assert.deepEqual(
        r.gates.map((g) => g.gate),
        ["gate-bash", "gate-env", "gate-egress"],
      );
      const groups = egressGroups(home);
      assert.deepEqual(
        groups.map((g) => g.matcher),
        ["Bash|PowerShell|WebFetch"],
      );
      assert.equal(groups[0].hooks[0].onFailure, "block");
      const commands = (read(home).hooks?.PreToolUse ?? []).flatMap((g) =>
        g.hooks.map((h) => h.command),
      );
      assert.ok(!commands.some((c) => c.endsWith(" gate-fs")), "no user-level gate-fs");
      const again = await installUserGates(home, process.platform, { egress: true });
      assert.equal(again.action, "unchanged", again.detail);
    }),
  );

  it(
    "refreshes kit's gate-egress already in the file, and widens a stale matcher, without the flag",
    withHome(async (home) => {
      mkdirSync(join(home, ".claude"));
      const stale = {
        hooks: {
          PreToolUse: [
            { matcher: "Bash", hooks: [{ type: "command", command: "/old/kit gate-egress" }] },
          ],
        },
      };
      writeFileSync(userSettingsPath(home), JSON.stringify(stale));
      const r = await installUserGates(home);
      assert.equal(r.action, "updated", r.detail);
      const groups = egressGroups(home);
      assert.equal(groups.length, 1);
      assert.equal(groups[0].matcher, "Bash|PowerShell|WebFetch");
      assert.notEqual(groups[0].hooks[0].command, "/old/kit gate-egress");
    }),
  );
});

describe("installUserGates: the secret-read floor", () => {
  it(
    "writes the Read deny rules and the sandbox denyRead, without turning the sandbox on",
    withHome(async (home) => {
      const r = await installUserGates(home, "linux");
      assert.equal(r.action, "created", r.detail);
      const after = read(home);
      assert.deepEqual(after.permissions?.deny, READ_FLOOR);
      assert.deepEqual(after.sandbox?.filesystem?.denyRead, DENY_READ);
      assert.equal(after.sandbox?.enabled, undefined, "kit leaves the sandbox switch to the user");
      assert.deepEqual(r.floor, {
        addedDeny: READ_FLOOR,
        addedDenyRead: DENY_READ,
        denyRead: "written",
      });
    }),
  );

  it(
    "merges into the user's deny rules and sandbox without dropping or reordering one",
    withHome(async (home) => {
      mkdirSync(join(home, ".claude"));
      const mine = {
        permissions: { allow: ["Bash(ls:*)"], deny: ["Bash(rm -rf:*)", "Read(.env)"] },
        sandbox: { enabled: false, filesystem: { denyRead: ["~/secrets"] }, network: { x: 1 } },
      };
      writeFileSync(userSettingsPath(home), JSON.stringify(mine));
      const r = await installUserGates(home, "linux");
      assert.equal(r.action, "updated", r.detail);
      const after = read(home);
      const deny = after.permissions?.deny ?? [];
      assert.deepEqual(
        deny.slice(0, 2),
        ["Bash(rm -rf:*)", "Read(.env)"],
        "the user's own stay first",
      );
      for (const rule of READ_FLOOR) assert.equal(deny.filter((d) => d === rule).length, 1, rule);
      assert.ok(
        deny.indexOf("Read(!.env.example)") > deny.indexOf("Read(.env.*)"),
        "carve-out last",
      );
      assert.deepEqual(after.permissions?.allow, ["Bash(ls:*)"]);
      assert.deepEqual(after.sandbox?.filesystem?.denyRead, ["~/secrets", ...DENY_READ]);
      assert.equal(after.sandbox?.enabled, false, "an explicit off stays off");
      assert.deepEqual((after.sandbox as { network?: unknown }).network, { x: 1 });
      assert.deepEqual(
        r.floor?.addedDeny,
        READ_FLOOR.filter((x) => x !== "Read(.env)"),
      );
    }),
  );

  it(
    "is unchanged on a second run, with no duplicate rule",
    withHome(async (home) => {
      await installUserGates(home, "linux");
      const first = readFileSync(userSettingsPath(home), "utf-8");
      const r = await installUserGates(home, "linux");
      assert.equal(r.action, "unchanged", r.detail);
      assert.equal(readFileSync(userSettingsPath(home), "utf-8"), first);
      assert.deepEqual(r.floor, { addedDeny: [], addedDenyRead: [], denyRead: "written" });
    }),
  );

  it(
    "writes the deny rules but no sandbox key on native Windows, where the sandbox does not run",
    withHome(async (home) => {
      const r = await installUserGates(home, "win32");
      assert.equal(r.action, "created", r.detail);
      const after = read(home);
      assert.deepEqual(after.permissions?.deny, READ_FLOOR);
      assert.equal(after.sandbox, undefined);
      assert.equal(r.floor?.denyRead, "skipped-win32");
    }),
  );
});

describe("installUserGates: what it refuses", () => {
  it(
    "refuses a file that is not JSON, and leaves it as it was",
    withHome(async (home) => {
      mkdirSync(join(home, ".claude"));
      writeFileSync(userSettingsPath(home), "{ not json");
      const r = await installUserGates(home);
      assert.equal(r.action, "failed");
      assert.match(r.detail ?? "", /not valid JSON/);
      assert.equal(readFileSync(userSettingsPath(home), "utf-8"), "{ not json");
      assert.equal(existsSync(`${userSettingsPath(home)}.bak`), false);
    }),
  );

  it(
    "refuses a file whose hooks, deny rules or denyRead cannot take kit's entries",
    withHome(async (home) => {
      mkdirSync(join(home, ".claude"));
      const docs = [
        "[]",
        '{"hooks":[]}',
        '{"hooks":{"PreToolUse":{}}}',
        '{"permissions":[]}',
        '{"permissions":{"deny":"Read(.env)"}}',
        '{"sandbox":{"filesystem":{"denyRead":"~/.ssh"}}}',
      ];
      for (const doc of docs) {
        writeFileSync(userSettingsPath(home), doc);
        const r = await installUserGates(home);
        assert.equal(r.action, "failed", doc);
        assert.equal(readFileSync(userSettingsPath(home), "utf-8"), doc);
      }
    }),
  );

  it(
    "writes nothing in read-only mode",
    withHome(async (home) => {
      const prev = process.env.KIT_READ_ONLY;
      process.env.KIT_READ_ONLY = "1";
      try {
        const r = await installUserGates(home);
        assert.equal(r.action, "skipped");
        assert.equal(existsSync(userSettingsPath(home)), false);
      } finally {
        if (prev === undefined) delete process.env.KIT_READ_ONLY;
        else process.env.KIT_READ_ONLY = prev;
      }
    }),
  );
});

describe("describeUserGates", () => {
  it("names the file, each gate, the backup and the reach", () => {
    const lines = describeUserGates({
      file: "/h/.claude/settings.json",
      action: "updated",
      backup: "/h/.claude/settings.json.bak",
      gates: [
        { gate: "gate-bash", result: { file: ".claude/settings.json", action: "updated" } },
        { gate: "gate-env", result: { file: ".claude/settings.json", action: "unchanged" } },
      ],
    });
    assert.deepEqual(lines, [
      "/h/.claude/settings.json: updated",
      "  gate-bash: updated",
      "  gate-env: unchanged",
      "  gate-egress: not written (opt in with --broker-gate)",
      "the file as it was: /h/.claude/settings.json.bak",
      "Claude Code now runs these gates in every project on this machine.",
    ]);
    assert.ok(
      describeUserGates({
        file: "/h/.claude/settings.json",
        action: "updated",
        gates: [
          { gate: "gate-egress", result: { file: ".claude/settings.json", action: "updated" } },
        ],
      }).includes("  gate-egress: updated"),
    );
    const failed = describeUserGates({ file: "/f", action: "failed", detail: "why", gates: [] });
    assert.deepEqual(failed, ["/f: failed (why)"]);
  });

  it("names the deny rules and the denyRead it wrote, and says the sandbox stays the user's", () => {
    const lines = describeUserGates({
      file: "/h/.claude/settings.json",
      action: "created",
      gates: [],
      floor: { addedDeny: READ_FLOOR, addedDenyRead: [], denyRead: "skipped-win32" },
    });
    assert.deepEqual(lines.slice(1), [
      "  gate-egress: not written (opt in with --broker-gate)",
      "  Read deny rules: 10 added (credential dirs, .env*, .env.example carved out)",
      "  sandbox.filesystem.denyRead: not written: Claude Code's sandbox does not run on native Windows",
      "Claude Code now runs these gates and deny rules in every project on this machine.",
    ]);
  });
});

describe("userFloorCoverage", () => {
  it("names what each harness gets at user level, and every harness that gets nothing", () => {
    const lines = userFloorCoverage();
    assert.match(
      lines[0],
      /Claude Code: gate-bash, gate-mcp, gate-env, 10 Read deny rules, sandbox denyRead/,
    );
    assert.match(lines[0], /gate-egress with --broker-gate/);
    assert.match(lines[1], /Codex: gate-bash/);
    for (const name of ["Cursor", "Gemini CLI", "OpenCode", "Cline", "Amazon Q", "Kiro", "Aider"]) {
      assert.match(lines[2], new RegExp(name), name);
    }
  });
});

describe("installUserGates with CLAUDE_CONFIG_DIR", () => {
  // kit-research turnstone-vs-kit: Claude Code started with CLAUDE_CONFIG_DIR reads its user
  // settings there and never from ~/.claude, so that is where the gates must go.
  it(
    "writes into $CLAUDE_CONFIG_DIR/settings.json when the variable is set, and says so",
    withHome(async (home) => {
      mkdirSync(join(home, ".claude"));
      const dir = join(home, "chat", "home");
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "settings.json"), "{}");
      const env = { CLAUDE_CONFIG_DIR: dir };
      const r = await installUserGates(home, "linux", { env });
      assert.equal(r.action, "updated", r.detail);
      assert.equal(r.file, join(dir, "settings.json"));
      assert.deepEqual(r.configDir, { variable: "CLAUDE_CONFIG_DIR", dir });
      assert.deepEqual(
        readdirSync(join(home, ".claude")),
        [],
        "~/.claude untouched, no marker either",
      );
      assert.equal(userGateCommands(home, env).length, 4);
      assert.equal(userGateCommands(home).length, 0, "an explicit home without env is ~/.claude");
      const text = describeUserGates(r).join("\n");
      assert.match(
        text,
        new RegExp(
          `written to ${dir.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")} because CLAUDE_CONFIG_DIR is set`,
        ),
      );
      assert.match(text, /in every project started with CLAUDE_CONFIG_DIR=/);
      for (const g of r.gates) assert.equal(g.result.file, join(dir, "settings.json"));
      const again = await installUserGates(home, "linux", { env });
      assert.equal(again.action, "unchanged", "idempotent in the config home too");
    }),
  );

  it(
    "keeps ~/.claude when CLAUDE_CONFIG_DIR names it",
    withHome(async (home) => {
      mkdirSync(join(home, ".claude"));
      const r = await installUserGates(home, "linux", {
        env: { CLAUDE_CONFIG_DIR: join(home, ".claude") },
      });
      assert.equal(r.action, "created", r.detail);
      assert.equal(r.configDir, undefined, "no note when the variable names the default");
      assert.equal(userGateCommands(home).length, 4);
    }),
  );
});
