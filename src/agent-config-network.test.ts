/** The signed egress list as Claude Code's sandbox allowlist: only from a verified scope. */
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  describeSandboxDomains,
  installSandboxDomains,
  mergeSandboxDomains,
  sandboxDomains,
} from "./agent-config-network.js";
import { loadOrCreateIdentity } from "./identity.js";
import { PROFILE_FILE } from "./profile/schema.js";
import { signProfile } from "./profile/sign.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

let home: string;
let proj: string;
let saved: string | undefined;
const settings = () => join(proj, ".claude", "settings.json");
const read = () => JSON.parse(readFileSync(settings(), "utf-8"));
// The settings are written the same way on every platform; the sandbox runs on this one.
const install = () => installSandboxDomains(proj, "linux");

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), "kit-net-id-"));
  proj = mkdtempSync(join(tmpdir(), "kit-net-"));
  saved = process.env.KIT_IDENTITY_DIR;
  process.env.KIT_IDENTITY_DIR = home;
  loadOrCreateIdentity();
  mkdirSync(join(proj, ".claude"));
  writeFileSync(settings(), '{"sandbox":{"enabled":true,"network":{"allowedDomains":[]}}}');
  const scope = 'version = 1\n[scope]\negress = ["api.ok.example", ".reg.example"]\n';
  writeFileSync(join(proj, PROFILE_FILE), scope);
  await signProfile(proj);
});

afterEach(() => {
  if (saved === undefined) delete process.env.KIT_IDENTITY_DIR;
  else process.env.KIT_IDENTITY_DIR = saved;
  rmTemp(home);
  rmTemp(proj);
});

describe("installSandboxDomains", () => {
  it("writes the verified scope once, a suffix as the domain and its subdomains", async () => {
    const wanted = ["api.ok.example", "reg.example", "*.reg.example"];
    assert.deepEqual((await install()).added, wanted);
    assert.deepEqual(read().sandbox, { enabled: true, network: { allowedDomains: wanted } });
    assert.equal((await install()).action, "unchanged");
  });

  it("writes nothing from a scope that is changed after signing, or not signed", async () => {
    const before = readFileSync(settings(), "utf-8");
    writeFileSync(join(proj, PROFILE_FILE), 'version = 1\n[scope]\negress = ["other.example"]\n');
    assert.match((await install()).detail ?? "", /no verified \[scope\]/);
    rmSync(join(proj, ".kit-profile.sig"), { force: true });
    assert.equal((await install()).action, "skipped");
    assert.equal(readFileSync(settings(), "utf-8"), before);
  });

  it("keeps an entry outside the scope and names it", async () => {
    const mine = ["other.example", "*.eu.reg.example", "*.example", "api.ok.example"];
    writeFileSync(settings(), JSON.stringify({ sandbox: { network: { allowedDomains: mine } } }));
    const result = await install();
    assert.deepEqual(result.outside, ["other.example", "*.example"]);
    assert.deepEqual(read().sandbox.network.allowedDomains.slice(0, 4), mine);
    assert.match(describeSandboxDomains(result)[1], /also lists other\.example, \*\.example/);
  });

  it("leaves a settings file it cannot read, and native Windows, alone", async () => {
    for (const text of [
      "{",
      "[]",
      '{"sandbox":true}',
      '{"sandbox":{"network":{"allowedDomains":"x"}}}',
    ]) {
      writeFileSync(settings(), text);
      assert.equal((await install()).action, "failed", text);
      assert.equal(readFileSync(settings(), "utf-8"), text);
    }
    assert.equal((await installSandboxDomains(proj, "win32")).action, "skipped");
  });
});

describe("sandboxDomains and mergeSandboxDomains", () => {
  it("never yield an entry for every host", () => {
    assert.deepEqual(sandboxDomains(["", " ", ".", "A.Example"]), ["a.example"]);
    const merged = mergeSandboxDomains("{}", ["a.example"]);
    assert.ok("added" in merged && merged.added.length === 1);
  });
});
