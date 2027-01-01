import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "../temp-cleanup.test-support.js";

const DIST = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(DIST, "cli.js");

function runCli(args: string[], cwd: string, env: NodeJS.ProcessEnv) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8", env });
}

describe("kit proof CLI (steps 3a and 3b)", () => {
  it("publishes to a company folder, reads overview read-only, and refuses publish in read-only mode", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-proof-cli-"));
    try {
      const home = join(dir, "home");
      const repo = join(dir, "repo");
      const company = join(dir, "company");
      mkdirSync(home, { recursive: true });
      mkdirSync(repo, { recursive: true });
      const env = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        KIT_IDENTITY_DIR: join(home, ".kit"),
        KIT_GATE_PROOF_FILE: join(home, ".kit", "gate-proofs.jsonl"),
        KIT_NO_UPDATE_CHECK: "1",
        KIT_AUDIT_ANCHOR: "0",
      };

      const refused = runCli(["proof", "publish", "--dir", company, "--read-only"], repo, env);
      assert.notEqual(refused.status, 0);

      const pub = runCli(["proof", "publish", "--dir", company, "--json"], repo, env);
      assert.equal(pub.status, 0, pub.stderr);
      const published = JSON.parse(pub.stdout);
      assert.equal(published.ok, true);

      const ov = runCli(
        ["proof", "overview", "--dir", company, "--json", "--read-only"],
        repo,
        env,
      );
      assert.equal(ov.status, 0, ov.stderr);
      const overview = JSON.parse(ov.stdout);
      assert.equal(overview.entries.length, 1);
      // No receipt + no trusted key yet => never reported as ok!
      assert.notEqual(overview.entries[0].status, "ok");
    } finally {
      rmTemp(dir);
    }
  });
});
