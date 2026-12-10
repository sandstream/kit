/**
 * `kit check --read-only` writes exactly what its banner says it writes.
 *
 * The banner used to say "all writes will be refused" while one run still created
 * `~/.kit/memory.db`, `~/.kit/device-id`, the update and tool-currency caches, and the audit log.
 * Read-only mode now keeps only the audit log (a refusal is kit's own evidence) and the banner
 * names it. This runs the real CLI against an empty HOME and an empty project and compares the
 * files that appear with that claim.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { describe, it } from "node:test";

const adjacentCli = resolve(import.meta.dirname, "cli.js");
const CLI = existsSync(adjacentCli) ? adjacentCli : resolve(import.meta.dirname, "../dist/cli.js");

/** Every file under `root`, as `/`-joined paths relative to it. */
function filesUnder(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out.push(relative(root, full).split(sep).join("/"));
    }
  };
  if (existsSync(root)) walk(root);
  return out.sort();
}

/** The files the banner's "its own audit log" covers, in HOME and in the project. */
const AUDIT_LOG_HOME = /^\.kit\/audit-anchor\.(json|json\.lock(\.sqlite)?|key)$/;
const AUDIT_LOG_PROJECT = /^\.kit-audit\.jsonl(\.lock(\.sqlite)?)?$/;

describe("kit check --read-only", () => {
  it("creates only the audit log its banner names", () => {
    const base = mkdtempSync(join(tmpdir(), "kit-ro-writes-"));
    const home = join(base, "home");
    const project = join(base, "project");
    // Third-party CLIs that a check row asks (gcloud for the context row, mise for the tools row)
    // keep their own logs and state under HOME. They are not kit's writes, so their state goes to a directory not scanned here.
    const vendorState = join(base, "vendor-state");
    try {
      for (const dir of [home, project, vendorState]) mkdirSync(dir);
      writeFileSync(join(project, ".kit.toml"), "version = 1\n");
      writeFileSync(
        join(project, "package.json"),
        JSON.stringify({ name: "read-only-writes", version: "1.0.0", private: true }) + "\n",
      );
      const before = { home: filesUnder(home), project: filesUnder(project) };

      const env: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        KIT_NO_DOWNLOAD: "1",
        // No registry lookup from a test; the cache write it would make is guarded all the same.
        KIT_NO_UPDATE_CHECK: "1",
        KIT_HIDE_HOOK_SKIP_BANNER: "1",
        CLOUDSDK_CONFIG: join(vendorState, "gcloud"),
        AZURE_CONFIG_DIR: join(vendorState, "azure"),
        DOCKER_CONFIG: join(vendorState, "docker"),
        MISE_STATE_DIR: join(vendorState, "mise-state"),
        MISE_CACHE_DIR: join(vendorState, "mise-cache"),
      };
      // CI=true and KIT_TOOL_CURRENCY=off (scripts/test.mjs) skip the tool-currency refresh, and
      // KIT_AUDIT_ANCHOR=0 skips the anchor: this test must see each of them as a user would.
      for (const key of [
        "CI",
        "KIT_TOOL_CURRENCY",
        "KIT_AUDIT_ANCHOR",
        "KIT_READ_ONLY",
        "KIT_MEMORY_DIR",
        "KIT_MEMORY_DB",
        "KIT_IDENTITY_DIR",
        "KIT_AUDIT_ANCHOR_DIR",
        "KIT_DEVICE_ID",
      ]) {
        delete env[key];
      }

      const result = spawnSync(process.execPath, [CLI, "check", "--read-only"], {
        cwd: project,
        encoding: "utf-8",
        env,
        timeout: 120_000,
      });
      assert.equal(result.error, undefined, String(result.error));
      const stderr = result.stderr ?? "";
      assert.match(stderr, /read-only mode active/);
      assert.match(
        stderr,
        /kit writes only its own audit log \(\.kit-audit\.jsonl and ~\/\.kit\/audit-anchor\.\*\)/,
        "the banner names what read-only mode still writes",
      );

      const createdHome = filesUnder(home).filter((f) => !before.home.includes(f));
      const createdProject = filesUnder(project).filter((f) => !before.project.includes(f));
      assert.deepEqual(
        createdHome.filter((f) => !AUDIT_LOG_HOME.test(f)),
        [],
        "HOME files outside the audit log",
      );
      assert.deepEqual(
        createdProject.filter((f) => !AUDIT_LOG_PROJECT.test(f)),
        [],
        "project files outside the audit log",
      );
    } finally {
      rmSync(base, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
  });
});
