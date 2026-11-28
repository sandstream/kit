import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cmdProfile } from "./profile.js";
import { PROFILE_FILE } from "../profile/schema.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

let dir: string;
let cwd: string;
let argv: string[];
let logs: string[];
let origLog: typeof console.log;
let origErr: typeof console.error;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "kit-profile-cmd-"));
  cwd = process.cwd();
  process.chdir(dir);
  argv = process.argv;
  logs = [];
  origLog = console.log;
  origErr = console.error;
  console.log = (...a: unknown[]) => void logs.push(a.join(" "));
  console.error = (...a: unknown[]) => void logs.push(a.join(" "));
});

afterEach(() => {
  process.chdir(cwd);
  process.argv = argv;
  console.log = origLog;
  console.error = origErr;
  rmTemp(dir);
});

function setArgs(...sub: string[]): void {
  process.argv = ["node", "kit", "profile", ...sub];
}

describe("cmdProfile", () => {
  it("show skips honestly (exit 0, JSON) when no profile is declared", async () => {
    setArgs("show", "--json");
    const ok = await cmdProfile();
    assert.equal(ok, true);
    const out = JSON.parse(logs.join("\n"));
    assert.equal(out.skipped, true);
    assert.match(out.reason, /no profile/);
  });

  it("freeze snapshots the discovered toolchain into .kit-profile.toml", async () => {
    mkdirSync(join(dir, ".claude/skills/api-test"), { recursive: true });
    writeFileSync(join(dir, ".claude/skills/api-test/SKILL.md"), "# api-test\n");
    writeFileSync(
      join(dir, ".mcp.json"),
      JSON.stringify({ mcpServers: { postgres: { command: "npx x" } } }),
    );
    writeFileSync(join(dir, ".kit.toml"), `[secrets]\nstore = "1password"\n`);

    setArgs("freeze", "--json");
    const ok = await cmdProfile();
    assert.equal(ok, true);
    assert.ok(existsSync(join(dir, PROFILE_FILE)));
    const written = readFileSync(join(dir, PROFILE_FILE), "utf-8");
    assert.match(written, /api-test/);
    assert.match(written, /postgres/);
    assert.match(written, /1password/);
  });

  it("freeze preserves operator-authored sections (scope/workflows) verbatim", async () => {
    writeFileSync(
      join(dir, PROFILE_FILE),
      `version = 1\nname = "acme"\n[[workflows]]\nname = "release"\n[scope]\negress = ["api.acme.com"]\n`,
    );
    setArgs("freeze", "--json");
    const ok = await cmdProfile();
    assert.equal(ok, true);
    const out = JSON.parse(logs.join("\n"));
    assert.equal(out.profile.name, "acme");
    assert.equal(out.profile.workflows[0].name, "release");
    assert.deepEqual(out.profile.scope.egress, ["api.acme.com"]);
  });

  it("check is clean after freeze (round-trip)", async () => {
    mkdirSync(join(dir, ".claude/skills/s1"), { recursive: true });
    writeFileSync(join(dir, ".claude/skills/s1/SKILL.md"), "# s1\n");
    setArgs("freeze");
    await cmdProfile();

    setArgs("check", "--json");
    logs = [];
    const ok = await cmdProfile();
    assert.equal(ok, true);
    const out = JSON.parse(logs.join("\n"));
    assert.equal(out.clean, true);
    assert.equal(out.driftCount, 0);
  });

  it("check --gate exits non-zero on drift", async () => {
    // Declare a skill that isn't present → removed drift.
    writeFileSync(join(dir, PROFILE_FILE), `version = 1\n[[skills]]\nname = "ghost"\n`);
    setArgs("check", "--json", "--gate");
    const ok = await cmdProfile();
    assert.equal(ok, false); // gating: drift → non-zero
    const out = JSON.parse(logs.join("\n"));
    assert.equal(out.clean, false);
    assert.equal(out.gate, true);
  });

  it("check without --gate reports drift but still exits 0 (warn)", async () => {
    writeFileSync(join(dir, PROFILE_FILE), `version = 1\n[[skills]]\nname = "ghost"\n`);
    setArgs("check", "--json");
    const ok = await cmdProfile();
    assert.equal(ok, true); // warn: drift but exit 0
    const out = JSON.parse(logs.join("\n"));
    assert.equal(out.clean, false);
  });

  it("rejects an unknown subcommand", async () => {
    setArgs("bogus");
    const ok = await cmdProfile();
    assert.equal(ok, false);
    assert.match(logs.join("\n"), /usage: kit profile/);
  });
});

describe("cmdProfile freeze output", () => {
  it("prints the counts, the vault store and the fingerprint in text mode", async () => {
    mkdirSync(join(dir, ".claude/skills/api-test"), { recursive: true });
    writeFileSync(join(dir, ".claude/skills/api-test/SKILL.md"), "# api-test\n");
    writeFileSync(join(dir, ".kit.toml"), `[secrets]\nstore = "1password"\n`);
    setArgs("freeze");
    assert.equal(await cmdProfile(), true);
    const out = logs.join("\n");
    assert.match(out, /kit profile freeze/);
    assert.match(
      out,
      /1 skill\(s\), 0 mcp server\(s\), 0 plugin\(s\), 0 hook\(s\), vault store=1password/,
    );
    assert.doesNotMatch(out, /preserved operator-authored/);
  });

  it("keeps a declared vault and gates when nothing is discovered, and says so", async () => {
    writeFileSync(
      join(dir, PROFILE_FILE),
      `version = 1\n[vault]\nstore = "infisical"\n[gates]\nstandards = true\n`,
    );
    setArgs("freeze", "--json");
    assert.equal(await cmdProfile(), true);
    const out = JSON.parse(logs.join("\n"));
    assert.equal(out.frozen, true);
    assert.equal(out.profile.vault.store, "infisical");
    assert.deepEqual(out.profile.gates, { standards: true });
    logs.length = 0;
    setArgs("freeze");
    await cmdProfile();
    assert.match(logs.join("\n"), /preserved operator-authored sections/);
  });
});

describe("cmdProfile MCP launch identity", () => {
  const cfg = (server: unknown) => JSON.stringify({ mcpServers: { postgres: server } });

  it("gates a changed launch argument and passes the original launch", async () => {
    const config = join(dir, ".mcp.json");
    writeFileSync(config, cfg({ command: "private-test-launcher", args: ["--original"] }));
    setArgs("freeze", "--json");
    assert.equal(await cmdProfile(), true);
    const { profile } = JSON.parse(logs.join("\n"));
    const frozen = readFileSync(join(dir, PROFILE_FILE), "utf8");
    assert.match(profile.mcp[0].launch_sha256, /^[0-9a-f]{64}$/);
    assert.doesNotMatch(frozen, /private-test-launcher|--original/);
    setArgs("check", "--gate", "--json");
    assert.equal(await cmdProfile(), true);

    logs.length = 0;
    writeFileSync(config, cfg({ command: "private-test-launcher", args: ["--changed"] }));
    assert.equal(await cmdProfile(), false);
    const out = JSON.parse(logs.join("\n"));
    assert.deepEqual(out.entries, [{ kind: "mcp", name: "postgres", status: "identity-drift" }]);
    assert.equal(readFileSync(join(dir, PROFILE_FILE), "utf8"), frozen);
  });

  it("preserves the old profile on unsupported or malformed MCP configuration", async () => {
    const oldProfile = 'version = 1\n[[mcp]]\nname = "postgres"\n';
    writeFileSync(join(dir, PROFILE_FILE), oldProfile);
    for (const input of [cfg({ url: "https://test.invalid/?token=synthetic-marker" }), "{"]) {
      writeFileSync(join(dir, ".mcp.json"), input);
      setArgs("freeze", "--json");
      logs.length = 0;
      assert.equal(await cmdProfile(), false);
      const stdout = logs.join("\n");
      const out = JSON.parse(stdout);
      assert.equal(out.frozen, false);
      assert.doesNotMatch(stdout, /synthetic-marker/);
      assert.equal(readFileSync(join(dir, PROFILE_FILE), "utf8"), oldProfile);
    }
  });
});
