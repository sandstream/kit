import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { computeProfileDrift, discoverActualState, type DiscoveredState } from "./reconcile.js";
import type { KitProfile } from "./schema.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

function profile(over: Partial<KitProfile> = {}): KitProfile {
  return { version: 1, generated: "1970-01-01T00:00:00.000Z", ...over };
}

function actual(over: Partial<DiscoveredState> = {}): DiscoveredState {
  return { skills: [], mcp: [], workflows: null, plugins: null, hooks: [], ...over };
}

const launchA = "a".repeat(64);
const launchB = "b".repeat(64);

describe("computeProfileDrift components", () => {
  it("is clean when declared matches discovered exactly", () => {
    const d = computeProfileDrift(
      profile({ skills: [{ name: "api-test", version: "1.4.0" }] }),
      actual({ skills: [{ name: "api-test", version: "1.4.0" }] }),
    );
    assert.equal(d.clean, true);
    assert.equal(d.driftCount, 0);
    assert.equal(d.entries[0]?.status, "in-sync");
  });

  it("flags a declared-but-absent component as removed", () => {
    const d = computeProfileDrift(
      profile({ skills: [{ name: "legacy", version: "1.0.0" }] }),
      actual({ skills: [] }),
    );
    assert.equal(d.clean, false);
    assert.equal(d.driftCount, 1);
    assert.deepEqual(d.entries, [
      { kind: "skill", name: "legacy", status: "removed", declared: "1.0.0" },
    ]);
  });

  it("flags version-drift only when both sides pin a differing version", () => {
    const d = computeProfileDrift(
      profile({ skills: [{ name: "s", version: "1.0.0" }] }),
      actual({ skills: [{ name: "s", version: "2.1.0" }] }),
    );
    assert.equal(d.entries[0]?.status, "version-drift");
    assert.equal(d.entries[0]?.declared, "1.0.0");
    assert.equal(d.entries[0]?.found, "2.1.0");
  });

  it("does not flag drift when the declaration is unpinned", () => {
    const d = computeProfileDrift(
      profile({ skills: [{ name: "s" }] }),
      actual({ skills: [{ name: "s", version: "9.9.9" }] }),
    );
    assert.equal(d.clean, true);
    assert.equal(d.entries[0]?.status, "in-sync");
  });

  it("does not call it drift when the found version is unknown", () => {
    const d = computeProfileDrift(
      profile({ skills: [{ name: "s", version: "1.0.0" }] }),
      actual({ skills: [{ name: "s" }] }),
    );
    assert.equal(d.clean, true);
    assert.equal(d.entries[0]?.status, "in-sync");
  });
});

describe("computeProfileDrift reporting", () => {
  it("reports vault store in-sync / drift / not-declared", () => {
    assert.equal(
      computeProfileDrift(
        profile({ vault: { store: "1password" } }),
        actual({ vaultStore: "1password" }),
      ).vault?.status,
      "in-sync",
    );
    const drift = computeProfileDrift(
      profile({ vault: { store: "1password" } }),
      actual({ vaultStore: "vault" }),
    );
    assert.equal(drift.vault?.status, "drift");
    assert.equal(drift.driftCount, 1);
    assert.equal(computeProfileDrift(profile(), actual()).vault, null);
  });

  it("reports declared-but-undiscoverable kinds as unaudited, not clean-washed", () => {
    const d = computeProfileDrift(
      profile({ workflows: [{ name: "release" }], plugins: [{ name: "p" }] }),
      actual({ workflows: null, plugins: null }),
    );
    assert.deepEqual(d.unaudited, ["workflow", "plugin"]);
    // unaudited kinds must NOT emit drift entries and must NOT make the profile dirty
    assert.equal(d.entries.length, 0);
    assert.equal(d.driftCount, 0);
    assert.equal(d.clean, true);
  });

  it("does not mark a kind unaudited when nothing is declared for it", () => {
    const d = computeProfileDrift(profile(), actual({ workflows: null, plugins: null }));
    assert.deepEqual(d.unaudited, []);
  });

  it("sorts entries by kind, then name, then status — deterministically", () => {
    const p = profile({
      mcp: [{ name: "z-srv" }, { name: "a-srv" }],
      skills: [{ name: "beta" }],
    });
    const a = actual({
      skills: [{ name: "alpha" }], // added (alpha), removed (beta)
      mcp: [{ name: "a-srv" }, { name: "z-srv" }],
    });
    const one = computeProfileDrift(p, a);
    const two = computeProfileDrift(p, a);
    assert.deepEqual(one, two);
    // skills come before mcp; within skills alpha(added) before beta(removed)
    assert.equal(one.entries[0]?.kind, "skill");
    assert.equal(one.entries[0]?.name, "alpha");
    assert.equal(one.entries[1]?.name, "beta");
    assert.equal(one.entries[2]?.kind, "mcp");
  });
});

describe("computeProfileDrift MCP", () => {
  it("flags a present-but-undeclared component as added", () => {
    const d = computeProfileDrift(profile({ mcp: [] }), actual({ mcp: [{ name: "some-server" }] }));
    assert.equal(d.driftCount, 1);
    assert.deepEqual(d.entries, [
      { kind: "mcp", name: "some-server", status: "added", found: undefined },
    ]);
  });

  it("requires observed and declared MCP launch identities to verify a matching alias", () => {
    const legacy = { name: "fixture" };
    const pinned = { ...legacy, launch_sha256: launchA };
    for (const [declared, found] of [
      [legacy, pinned],
      [pinned, legacy],
      [legacy, legacy],
    ] as const) {
      const d = computeProfileDrift(profile({ mcp: [declared] }), actual({ mcp: [found] }));
      assert.equal(d.entries[0]?.status, "unverified");
      assert.equal(d.driftCount, 1);
      assert.equal(d.clean, false);
    }
  });

  it("compares verified MCP launch identities before comparing versions", () => {
    const pinned = { name: "fixture", version: "1.0.0", launch_sha256: launchA };
    const declared = profile({ mcp: [pinned] });
    const unchanged = computeProfileDrift(declared, actual({ mcp: [pinned] }));
    assert.equal(unchanged.entries[0]?.status, "in-sync");
    assert.equal(unchanged.clean, true);
    assert.equal(Object.hasOwn(unchanged, "mcpIssues"), false);

    const upgraded = { ...pinned, version: "2.0.0" };
    const version = computeProfileDrift(declared, actual({ mcp: [upgraded] }));
    assert.equal(version.entries[0]?.status, "version-drift");

    const replaced = { ...upgraded, launch_sha256: launchB };
    const identity = computeProfileDrift(declared, actual({ mcp: [replaced] }));
    assert.deepEqual(identity.entries, [
      {
        kind: "mcp",
        name: "fixture",
        status: "identity-drift",
        declared: "1.0.0",
        found: "2.0.0",
      },
    ]);
    assert.equal(identity.driftCount, 1);
    assert.equal(identity.clean, false);
  });

  it("keeps duplicate legacy MCP aliases unverified with or without an exact match", () => {
    const pinned = { name: "fixture", launch_sha256: launchA };
    const declared = profile({ mcp: [pinned, pinned] });
    for (const mcp of [[pinned], []]) {
      const d = computeProfileDrift(declared, actual({ mcp }));
      assert.deepEqual(
        d.entries.map((entry) => entry.status),
        ["unverified", "unverified"],
      );
      assert.equal(d.driftCount, 2);
      assert.equal(d.clean, false);
    }
  });

  it("counts each MCP discovery issue without a declared or discovered server", () => {
    const mcpIssues = [".mcp.json", ".cursor/mcp.json"];
    const d = computeProfileDrift(profile(), actual({ mcpIssues }));
    assert.deepEqual(d.entries, []);
    assert.deepEqual(d.mcpIssues, mcpIssues);
    assert.equal(d.driftCount, 2);
    assert.equal(d.clean, false);
  });
});

describe("computeProfileDrift hooks", () => {
  const hook = { name: "Stop[1.1]", definition_sha256: "a".repeat(64), version: "b".repeat(64) };

  it("requires definition digests on both sides and a recorded script's discovered version", () => {
    const legacy = { name: hook.name, version: hook.version };
    const withoutScript = { name: hook.name, definition_sha256: hook.definition_sha256 };
    for (const [declared, found] of [
      [legacy, hook],
      [hook, legacy],
      [hook, withoutScript],
    ] as const) {
      const d = computeProfileDrift(profile({ hooks: [declared] }), actual({ hooks: [found] }));
      assert.equal(d.entries[0]?.status, "unverified");
      assert.equal(d.clean, false);
    }

    const unpinned = computeProfileDrift(
      profile({ hooks: [withoutScript] }),
      actual({ hooks: [withoutScript] }),
    );
    assert.equal(unpinned.clean, true);
  });

  it("reports changed verified hook definitions and preserves verified script-version drift", () => {
    const declared = profile({ hooks: [hook] });
    const same = computeProfileDrift(declared, actual({ hooks: [hook] }));
    assert.equal(same.entries[0]?.status, "in-sync");
    assert.equal(same.clean, true);
    assert.equal(Object.hasOwn(same, "hookIssues"), false);

    const changedScript = { ...hook, version: "c".repeat(64) };
    const version = computeProfileDrift(declared, actual({ hooks: [changedScript] }));
    assert.equal(version.entries[0]?.status, "version-drift");

    const changedDefinition = { ...changedScript, definition_sha256: "d".repeat(64) };
    const definition = computeProfileDrift(declared, actual({ hooks: [changedDefinition] }));
    assert.equal(definition.entries[0]?.status, "identity-drift");
    assert.equal(definition.clean, false);
  });

  it("keeps duplicate declared hooks unverified even with an exact discovered match", () => {
    const d = computeProfileDrift(profile({ hooks: [hook, hook] }), actual({ hooks: [hook] }));
    assert.deepEqual(
      d.entries.map((entry) => entry.status),
      ["unverified", "unverified"],
    );
    assert.equal(d.driftCount, 2);
    assert.equal(d.clean, false);
  });

  it("counts unrecorded hooks and every hook discovery issue", () => {
    const hookIssues = [".claude/settings.json", ".claude/settings.local.json"];
    const unsnapshotted = actual({ hooks: [hook], codeTools: [{ name: "tool" }] });
    const legacy = computeProfileDrift(profile(), unsnapshotted);
    assert.deepEqual(legacy.entries, []);
    assert.deepEqual(legacy.notRecorded, ["hook", "code-tool"]);
    assert.equal(legacy.driftCount, 1);
    assert.equal(legacy.clean, false);

    const incomplete = computeProfileDrift(profile({ hooks: [hook] }), {
      ...unsnapshotted,
      hookIssues,
    });
    assert.equal(incomplete.entries[0]?.status, "in-sync");
    assert.deepEqual(incomplete.hookIssues, hookIssues);
    assert.equal(incomplete.driftCount, 2);
    assert.equal(incomplete.clean, false);
  });
});

describe("discoverActualState", () => {
  it("discovers skills + MCP servers + plugins + vault store; workflows remain unknown", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-reconcile-"));
    try {
      mkdirSync(join(dir, ".claude/skills/api-test"), { recursive: true });
      writeFileSync(join(dir, ".claude/skills/api-test/SKILL.md"), "# api-test\n");
      writeFileSync(
        join(dir, ".mcp.json"),
        JSON.stringify({
          mcpServers: { postgres: { command: "fixture-server", args: ["example"] } },
        }),
      );
      writeFileSync(join(dir, "package.json"), JSON.stringify({ kitPlugins: ["@acme/kit-x"] }));
      writeFileSync(join(dir, ".kit.toml"), `[secrets]\nstore = "1password"\n`);

      const state = await discoverActualState(dir);
      assert.deepEqual(
        state.skills.map((s) => s.name),
        ["api-test"],
      );
      assert.deepEqual(
        state.mcp.map((s) => s.name),
        ["postgres"],
      );
      assert.match(state.mcp[0]?.launch_sha256 ?? "", /^[a-f0-9]{64}$/);
      assert.equal(Object.hasOwn(state, "mcpIssues"), false);
      assert.equal(JSON.stringify(state.mcp).includes("fixture-server"), false);
      assert.deepEqual(
        state.plugins?.map((p) => p.name),
        ["@acme/kit-x"],
      );
      assert.equal(state.vaultStore, "1password");
      assert.equal(state.workflows, null); // no on-disk workflow convention yet
    } finally {
      rmTemp(dir);
    }
  });

  it("degrades to unknown vault store when there is no .kit.toml (never throws)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-reconcile-"));
    try {
      const state = await discoverActualState(dir);
      assert.equal(state.vaultStore, undefined);
      assert.deepEqual(state.skills, []);
      assert.deepEqual(state.mcp, []);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("hook discovery issues", () => {
  it("retains malformed hook settings as incomplete discovery in drift", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-reconcile-"));
    try {
      mkdirSync(join(dir, ".claude"));
      writeFileSync(join(dir, ".claude", "settings.json"), "{");
      const state = await discoverActualState(dir);
      const d = computeProfileDrift(profile(), state);
      assert.deepEqual(d.entries, []);
      assert.ok(state.hookIssues?.some((issue) => issue.includes(".claude/settings.json")));
      assert.deepEqual(d.hookIssues, state.hookIssues);
      assert.equal(d.clean, false);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("discovered profile drift", () => {
  it("feeds computeProfileDrift end-to-end (declared profile vs a real temp project)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-reconcile-"));
    try {
      mkdirSync(join(dir, ".claude/skills/api-test"), { recursive: true });
      writeFileSync(join(dir, ".claude/skills/api-test/SKILL.md"), "# api-test\n");
      const state = await discoverActualState(dir);
      const d = computeProfileDrift(profile({ skills: [{ name: "api-test" }] }), state);
      assert.equal(d.clean, true);
    } finally {
      rmTemp(dir);
    }
  });

  it("retains discovered MCP drift when another MCP config is malformed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-reconcile-"));
    try {
      const writeServer = (arg: string): void => {
        writeFileSync(
          join(dir, ".mcp.json"),
          JSON.stringify({ mcpServers: { fixture: { command: "fixture-server", args: [arg] } } }),
        );
      };
      writeServer("before");
      const baseline = await discoverActualState(dir);
      const declared = profile({ mcp: baseline.mcp });
      assert.equal(computeProfileDrift(declared, baseline).clean, true);

      writeServer("after");
      mkdirSync(join(dir, ".cursor"));
      writeFileSync(join(dir, ".cursor", "mcp.json"), "{");
      const d = computeProfileDrift(declared, await discoverActualState(dir));
      assert.equal(d.entries[0]?.status, "identity-drift");
      assert.deepEqual(d.mcpIssues, [".cursor/mcp.json"]);
      assert.equal(d.driftCount, 2);
      assert.equal(d.clean, false);
    } finally {
      rmTemp(dir);
    }
  });

  it("audits plugin drift now that plugins are discoverable (was previously unaudited)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-reconcile-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ kitPlugins: ["@acme/kit-x"] }));
      const state = await discoverActualState(dir);
      // declared a DIFFERENT plugin → the declared one is removed, the present one is added
      const d = computeProfileDrift(profile({ plugins: [{ name: "@acme/kit-old" }] }), state);
      assert.deepEqual(d.unaudited, []); // no longer unaudited
      const statuses = Object.fromEntries(
        d.entries.filter((e) => e.kind === "plugin").map((e) => [e.name, e.status]),
      );
      assert.equal(statuses["@acme/kit-old"], "removed");
      assert.equal(statuses["@acme/kit-x"], "added");
    } finally {
      rmTemp(dir);
    }
  });
});
