import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cmdPanic } from "./panic.js";
import { loadOrCreateIdentity, tryLoadIdentity, loadRevocations } from "../identity.js";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { CONTAIN_BEFORE_REVOKE } from "../contain-before-revoke.js";

// kit panic reaches rotateIdentity() directly, whose guard is env-only. A policy-only
// mandate must still block it — otherwise panic re-mints exactly the same-UID file key the
// mandate forbids (verify Finding #2).
describe("kit panic — hardware mandate", () => {
  let idDir: string;
  let cwd: string;
  const saved = {
    id: process.env.KIT_IDENTITY_DIR,
    anchor: process.env.KIT_AUDIT_ANCHOR,
    argv: process.argv,
    cwd: process.cwd(),
  };

  beforeEach(() => {
    idDir = mkdtempSync(join(tmpdir(), "kit-panic-id-"));
    cwd = mkdtempSync(join(tmpdir(), "kit-panic-cwd-"));
    process.env.KIT_IDENTITY_DIR = idDir;
    process.env.KIT_AUDIT_ANCHOR = "0";
    delete process.env.KIT_REQUIRE_HARDWARE_IDENTITY;
  });
  afterEach(() => {
    process.env.KIT_IDENTITY_DIR = saved.id;
    if (saved.anchor === undefined) delete process.env.KIT_AUDIT_ANCHOR;
    else process.env.KIT_AUDIT_ANCHOR = saved.anchor;
    process.argv = saved.argv;
    process.chdir(saved.cwd);
    rmTemp(idDir);
    rmTemp(cwd);
  });

  it("refuses to rotate (mint a file key) under a policy-only mandate", async () => {
    const id0 = loadOrCreateIdentity().identity; // identity exists BEFORE the policy
    writeFileSync(join(cwd, ".kit-policy.toml"), "version = 1\nrequire_hardware_identity = true\n");
    process.chdir(cwd); // getCurrentProjectRoot() → cwd (non-git temp) → finds the policy
    process.argv = ["node", "kit", "panic", "--no-checklist"];

    const ok = await cmdPanic();
    assert.equal(ok, false, "panic must fail closed under the mandate");
    // Identity was NOT rotated (no fresh file key minted) and nothing was revoked.
    assert.equal(tryLoadIdentity()?.id, id0.id, "identity must be unchanged (no rotation)");
    assert.equal(loadRevocations().length, 0, "no revocation recorded");
  });
});

// kit-research `artex-divd-incident-and-advisories-vs-kit`, plan item 2: the checklist names this
// project's own secrets and the accounts behind its agent harnesses, not only a fixed list.
describe("kit panic — project checklist", () => {
  let idDir: string;
  let cwd: string;
  const saved = { id: process.env.KIT_IDENTITY_DIR, argv: process.argv, cwd: process.cwd() };
  const anchor = process.env.KIT_AUDIT_ANCHOR;
  const log = console.log;

  beforeEach(() => {
    idDir = mkdtempSync(join(tmpdir(), "kit-panic-id-"));
    cwd = mkdtempSync(join(tmpdir(), "kit-panic-proj-"));
    process.env.KIT_IDENTITY_DIR = idDir;
    process.env.KIT_AUDIT_ANCHOR = "0";
    delete process.env.KIT_REQUIRE_HARDWARE_IDENTITY;
    loadOrCreateIdentity();
    process.chdir(cwd);
    process.argv = ["node", "kit", "panic"];
  });
  afterEach(() => {
    console.log = log;
    process.env.KIT_IDENTITY_DIR = saved.id;
    if (anchor === undefined) delete process.env.KIT_AUDIT_ANCHOR;
    else process.env.KIT_AUDIT_ANCHOR = anchor;
    process.argv = saved.argv;
    process.chdir(saved.cwd);
    rmTemp(idDir);
    rmTemp(cwd);
  });

  async function panicOutput(): Promise<string> {
    const out: string[] = [];
    console.log = (...a: unknown[]) => void out.push(a.join(" "));
    assert.equal(await cmdPanic(), true);
    console.log = log;
    return out.join("\n");
  }

  it("lists declared secret names, never values, and the harness accounts", async () => {
    writeFileSync(
      join(cwd, ".kit.toml"),
      '[secrets.keys]\nOPENAI_API_KEY = { source = "infisical", name = "OPENAI_API_KEY" }\n',
    );
    writeFileSync(join(cwd, ".env.example"), "DATABASE_URL=postgres://u:hunter2@db/x\n");
    mkdirSync(join(cwd, ".codex"));
    writeFileSync(join(cwd, "CLAUDE.md"), "# rules\n");
    const out = await panicOutput();
    assert.match(out, /infisical: OPENAI_API_KEY .*kit secrets incident infisical/);
    assert.match(out, /\.env\.example only: DATABASE_URL/);
    assert.doesNotMatch(out, /hunter2/, "a template value must never be printed");
    assert.match(out, /Claude Code → Anthropic/);
    assert.match(out, /Codex → OpenAI/);
    assert.doesNotMatch(out, /Gemini CLI →/, "a harness that is not configured is not listed");
  });

  it("says so when the manifest cannot be read, without quoting it", async () => {
    writeFileSync(
      join(cwd, ".kit.toml"),
      '[secrets.keys]\nX = { source = "config", value = "s3cr3t-v4lue"\n',
    );
    const out = await panicOutput();
    assert.match(out, /could not read \.kit\.toml .*NOT listed/);
    assert.doesNotMatch(out, /s3cr3t-v4lue/);
  });

  it("says so when there is no manifest at all", async () => {
    const out = await panicOutput();
    assert.match(out, /kit cannot list this project's secrets; check them by hand/);
  });

  it("says to contain the machine before the revocation checklist", async () => {
    const out = await panicOutput();
    const contain = out.indexOf(CONTAIN_BEFORE_REVOKE);
    assert.ok(contain >= 0 && contain < out.indexOf("GitHub: Revoke"), out);
  });
});
