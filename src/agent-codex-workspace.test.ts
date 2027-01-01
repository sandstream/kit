import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  classifyWritableRoot,
  resolveWritableRoot,
  riskyEnvName,
  runCodexWorkspace,
} from "./agent-codex-workspace.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** A shape-only Codex config: roots inside and outside the project, and `set` names. */
const CONFIG = [
  "[sandbox_workspace_write]",
  'writable_roots = ["~", "~/.ssh", "~/.codex", "PROJECT/build", "OUTSIDE"]',
  "",
  "[shell_environment_policy.set]",
  'EXAMPLE_BASE_URL = "http://127.0.0.1:3425"',
  'NODE_OPTIONS = "--require ./preload.js"',
  'HTTPS_PROXY = "http://127.0.0.1:3426"',
  'NODE_EXTRA_CA_CERTS = "/tmp/example-ca.pem"',
  'PLAIN_SETTING = "placeholder-value"',
  "",
].join("\n");

function fixture(): { home: string; root: string; outside: string; done: () => void } {
  const home = mkdtempSync(join(tmpdir(), "kit-codex-ws-home-"));
  const root = join(home, "proj");
  const outside = join(home, "elsewhere");
  mkdirSync(join(root, "build"), { recursive: true });
  mkdirSync(outside);
  mkdirSync(join(home, ".codex"));
  const toml = CONFIG.replace("PROJECT", root.replace(/\\/g, "/")).replace(
    "OUTSIDE",
    outside.replace(/\\/g, "/"),
  );
  writeFileSync(join(home, ".codex", "config.toml"), toml);
  return { home, root, outside, done: () => rmTemp(home) };
}

describe("resolveWritableRoot", () => {
  it("expands ~ to home and resolves a relative path against the config folder", () => {
    const home = resolve("/h");
    assert.equal(resolveWritableRoot("~", "/base", home), home);
    assert.equal(resolveWritableRoot("~/.ssh", "/base", home), join(home, ".ssh"));
    assert.equal(resolveWritableRoot("cache", resolve("/base"), home), resolve("/base", "cache"));
  });
});

describe("classifyWritableRoot", () => {
  it("tells a project folder, a sensitive folder, an ancestor and the filesystem root apart", () => {
    const f = fixture();
    try {
      const codex = join(f.home, ".codex");
      const c = (p: string) => classifyWritableRoot(p, f.root, f.home, codex);
      assert.deepEqual(c(join(f.root, "build")), { inside: true });
      assert.equal(c(f.home).inside, false);
      assert.match(JSON.stringify(c(f.home)), /holds the project/);
      assert.match(JSON.stringify(c(codex)), /agent configs or credentials/);
      assert.deepEqual(c(f.outside), {
        inside: false,
        reach: "a folder outside the project",
        wide: false,
      });
      assert.match(JSON.stringify(c(resolve("/"))), /whole filesystem/);
    } finally {
      f.done();
    }
  });

  it("resolves symlinked ancestors when the leaf folder does not exist yet", (t) => {
    if (process.platform === "win32") {
      t.skip("directory symlinks require elevation or developer mode on Windows");
      return;
    }
    const base = mkdtempSync(join(tmpdir(), "kit-codex-ws-sym-"));
    try {
      const realHome = join(base, "real-home");
      const linkHome = join(base, "link-home");
      mkdirSync(join(realHome, "proj"), { recursive: true });
      symlinkSync(realHome, linkHome, "dir");
      const root = join(linkHome, "proj");
      const codex = join(linkHome, ".codex");
      const ssh = classifyWritableRoot(join(linkHome, ".ssh"), root, linkHome, codex);
      assert.equal(ssh.inside, false);
      assert.equal(ssh.wide, true);
      assert.match(ssh.reach, /agent configs or credentials/);
      assert.deepEqual(classifyWritableRoot(join(root, "future"), root, linkHome, codex), {
        inside: true,
      });
    } finally {
      rmTemp(base);
    }
  });
});

describe("riskyEnvName", () => {
  it("flags routing, TLS and code-loading names, not a plain one", () => {
    for (const n of ["OPENAI_BASE_URL", "GEMINI_API_BASE", "HTTP_PROXY", "NODE_EXTRA_CA_CERTS"])
      assert.ok(riskyEnvName(n), n);
    for (const n of ["NODE_OPTIONS", "LD_PRELOAD", "PYTHONPATH", "DYLD_INSERT_LIBRARIES"])
      assert.match(riskyEnvName(n) ?? "", /loads code/);
    assert.equal(riskyEnvName("PLAIN_SETTING"), null);
  });
});

describe("runCodexWorkspace", () => {
  it("lists each root and set name; warns outside the project and for risky names", () => {
    const f = fixture();
    try {
      const rows = runCodexWorkspace(f.root, f.home, {});
      const by = (n: string) => rows.find((r) => r.name.includes(n));
      assert.equal(by("writable root ~ (")?.severity, "medium");
      assert.equal(by("writable root ~/.ssh")?.severity, "medium");
      assert.equal(by("writable root ~/.codex")?.severity, "medium");
      assert.equal(by("/build (")?.status, "pass");
      assert.equal(by("elsewhere (")?.severity, "low");
      for (const v of ["EXAMPLE_BASE_URL", "NODE_OPTIONS", "HTTPS_PROXY", "NODE_EXTRA_CA_CERTS"])
        assert.equal(by(`set ${v} `)?.status, "warn", v);
      assert.equal(by("set PLAIN_SETTING")?.status, "pass");
      assert.doesNotMatch(JSON.stringify(rows), /placeholder-value|3425|preload\.js|example-ca/);
      assert.equal(rows.length, 10);
    } finally {
      f.done();
    }
  });

  it("skips legacy [profiles.<name>] tables, which do not take these keys", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-codex-ws-home-"));
    try {
      mkdirSync(join(home, ".codex"));
      writeFileSync(
        join(home, ".codex", "config.toml"),
        '[profiles.p.shell_environment_policy.set]\nNODE_OPTIONS = "x"\n',
      );
      assert.deepEqual(runCodexWorkspace(join(home, "proj"), home, {}), []);
    } finally {
      rmTemp(home);
    }
  });
});

describe("kit agent-audit names Codex writable roots and set variables (magpie note)", () => {
  it("reports them from the user config.toml", () => {
    const f = fixture();
    try {
      const cli = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
      const r = spawnSync(process.execPath, [cli, "agent-audit", "--json"], {
        cwd: f.root,
        encoding: "utf-8",
        env: {
          ...process.env,
          HOME: f.home,
          USERPROFILE: f.home,
          KIT_NO_UPDATE_CHECK: "1",
          KIT_NO_DOWNLOAD: "1",
          KIT_AUDIT_ANCHOR: "0",
          CODEX_HOME: "",
          CLAUDE_CONFIG_DIR: "",
          XDG_CONFIG_HOME: "",
        },
        timeout: 120_000,
      });
      const names = (JSON.parse(r.stdout) as { results: { name: string }[] }).results.map(
        (x) => x.name,
      );
      assert.ok(
        names.includes("Codex writable root ~/.ssh (~/.codex/config.toml)"),
        names.join("\n"),
      );
      assert.ok(
        names.includes("Codex shell_environment_policy.set NODE_OPTIONS (~/.codex/config.toml)"),
        names.join("\n"),
      );
      assert.doesNotMatch(r.stdout, /placeholder-value/);
    } finally {
      f.done();
    }
  });
});
