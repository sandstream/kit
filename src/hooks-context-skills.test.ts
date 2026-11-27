import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { after, before, describe, it } from "node:test";
import { npmAuditInventoryDigest, npmAuditJsonDigest } from "./npm-audit-identity.js";

const CLI = fileURLToPath(new URL("./cli.js", import.meta.url));
const posix = process.platform !== "win32";

const AUDIT = JSON.stringify({
  auditReportVersion: 2,
  vulnerabilities: {
    "axe-core": {
      name: "axe-core",
      severity: "high",
      via: [
        {
          source: 1,
          name: "axe-core",
          title: "Example advisory",
          url: "https://github.com/advisories/GHSA-2222-3333-4444",
          severity: "high",
        },
      ],
    },
  },
  metadata: {
    vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0, total: 1 },
    dependencies: { total: 1 },
  },
});
const LOCKFILE = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    "": { dependencies: { "axe-core": "4.10.3" } },
    "node_modules/axe-core": { version: "4.10.3" },
  },
});
const OUTDATED = JSON.stringify({
  playwright: { current: "1.58.0", wanted: "1.58.0", latest: "2.0.0" },
});

function fixture() {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "kit-hookctx-")));
  const bin = join(home, "bin");
  const calls = join(home, "npm-calls.log");
  mkdirSync(bin);
  const scripts = join(home, ".claude", "skills", "tillganglighet", "scripts");
  const lockfile = join(scripts, "package-lock.json");
  mkdirSync(join(scripts, "node_modules"), { recursive: true });
  writeFileSync(join(scripts, "package.json"), '{"dependencies":{"axe-core":"4.10.3"}}');
  writeFileSync(lockfile, LOCKFILE);
  const observation = JSON.stringify({
    state: "complete",
    lock: npmAuditJsonDigest(realpathSync(lockfile)),
    inventory: npmAuditInventoryDigest([["node_modules/axe-core", "axe-core", "4.10.3"]]),
    report: npmAuditJsonDigest(JSON.parse(AUDIT)),
  });
  const shim = [
    `#!${process.execPath}`,
    "const fs = require('node:fs');",
    `const args = process.argv.slice(2);`,
    `const env = process.env;`,
    `fs.appendFileSync(${JSON.stringify(calls)}, args.join(' ') + ' token=' + (env.NPM_TOKEN || 'none') + ' git=' + (env.GIT_TERMINAL_PROMPT || 'unset') + '\\n');`,
    "if (args[0] === 'audit') {",
    `  process.stdout.write(${JSON.stringify(AUDIT)});`,
    `  if (!env.KIT_NPM_TEST_PARTIAL) process.stderr.write('KIT_NPM_AUDIT_OBSERVATION ' + env.KIT_NPM_AUDIT_OBSERVATION + ' ' + ${JSON.stringify(observation)} + '\\n');`,
    "  process.exitCode = 1;",
    "}",
    "if (args[0] === 'outdated') {",
    `  process.stdout.write(${JSON.stringify(OUTDATED)});`,
    "  process.exitCode = 1;",
    "}",
  ];
  writeFileSync(join(bin, "npm"), shim.join("\n") + "\n");
  chmodSync(join(bin, "npm"), 0o755);
  const run = (extra: Record<string, string> = {}, cwd: string = home) =>
    spawnSync(process.execPath, [CLI, "hooks", "context"], {
      cwd,
      encoding: "utf8",
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        PATH: bin + delimiter + (process.env.PATH ?? ""),
        NO_COLOR: "1",
        KIT_AIRGAP: "0",
        ...extra,
      },
    });
  const npmCalls = () =>
    existsSync(calls) ? readFileSync(calls, "utf8").split("\n").filter(Boolean).length : 0;
  return { home, bin, calls, lockfile, run, npmCalls };
}

function declare(title: string, body: (f: () => ReturnType<typeof fixture>) => void): void {
  describe(title, { skip: !posix }, () => {
    let current: ReturnType<typeof fixture>;
    before(() => {
      current = fixture();
    });
    after(() => rmSync(current.home, { recursive: true, force: true }));
    body(() => current);
  });
}

declare("kit hooks context reports skill dependencies", (f) => {
  const run = (extra: Record<string, string> = {}) => f().run(extra);
  const npmCalls = () => f().npmCalls();

  it("prints one plain line naming the skill, the vulnerability and the major behind", () => {
    const r = run();
    assert.equal(r.status, 0);
    const lines = r.stdout.split("\n").filter((l) => l.startsWith("kit: skill"));
    assert.equal(lines.length, 1, r.stdout + r.stderr);
    assert.match(lines[0], /tillganglighet/);
    assert.match(lines[0], /1 known vulnerability \(1 high\) in axe-core/);
    assert.match(lines[0], /playwright 1\.58\.0 \(latest 2\.0\.0\)/);
  });

  it("turns workspaces off and does not pass --prefix, which would make <folder>/etc/npmrc the global config", () => {
    const lines = readFileSync(f().calls, "utf8").split("\n").filter(Boolean);
    assert.ok(lines.length >= 2, lines.join("\n"));
    for (const line of lines) {
      assert.match(line, /--no-workspaces/);
      assert.doesNotMatch(line, /--prefix/);
    }
  });

  it("gives both npm calls an environment without tokens and with git prompts off", () => {
    f().run({ NPM_TOKEN: "super-secret-value" });
    rmSync(join(f().home, ".kit"), { recursive: true, force: true });
    writeFileSync(f().calls, "");
    f().run({ NPM_TOKEN: "super-secret-value" });
    const lines = readFileSync(f().calls, "utf8").split("\n").filter(Boolean);
    assert.ok(lines.length >= 2, lines.join("\n"));
    for (const line of lines) {
      assert.match(line, /token=none/);
      assert.match(line, /git=0/);
    }
  });

  it("repeats the finding from the cache without asking npm again", () => {
    const before = npmCalls();
    const r = run();
    assert.equal(r.status, 0);
    assert.match(r.stdout, /kit: skill "tillganglighet"/);
    assert.equal(npmCalls(), before);
  });

  it("shows a readable finding without caching an unverified audit", () => {
    rmSync(join(f().home, ".kit"), { recursive: true, force: true });
    writeFileSync(f().calls, "");
    for (let attempt = 0; attempt < 2; attempt++) {
      const r = run({ KIT_NPM_TEST_PARTIAL: "1" });
      assert.equal(r.status, 0);
      assert.match(r.stdout, /1 known vulnerability \(1 high\) in axe-core/);
      assert.match(r.stdout, /npm audit coverage is incomplete/);
    }
    const lines = readFileSync(f().calls, "utf8").trim().split("\n");
    assert.equal(lines.length, 2);
    assert.ok(lines.every((line) => line.startsWith("audit ")));
  });

  it("is silent when KIT_SKILL_DEPS_WATCH=0", () => {
    const r = run({ KIT_SKILL_DEPS_WATCH: "0" });
    assert.equal(r.status, 0);
    assert.doesNotMatch(r.stdout, /kit: skill/);
  });
});

declare("kit hooks context with a broken or untrusted setup", (f) => {
  const run = (extra: Record<string, string> = {}) => f().run(extra);
  const npmCalls = () => f().npmCalls();
  it("exits 0 and says nothing when npm is not usable", () => {
    rmSync(join(f().home, ".kit"), { recursive: true, force: true });
    writeFileSync(join(f().bin, "npm"), "#!/bin/sh\nexit 127\n");
    const r = run();
    assert.equal(r.status, 0);
    assert.doesNotMatch(r.stdout, /kit: skill/);
  });

  it("does not cache a failed audit as clean: the next session asks again", () => {
    rmSync(join(f().home, ".kit"), { recursive: true, force: true });
    writeFileSync(
      join(f().bin, "npm"),
      `#!/bin/sh\necho "$1" >> '${f().calls}'\ncase "$1" in\n  audit) echo '{"error":{"code":"ENOTFOUND","summary":"offline"}}'; exit 1;;\nesac\nexit 0\n`,
    );
    const first = npmCalls();
    assert.doesNotMatch(run().stdout, /kit: skill/);
    const afterFirst = npmCalls();
    assert.ok(afterFirst > first);
    run();
    assert.ok(npmCalls() > afterFirst, "an error must not be cached as a clean result");
  });

  it("does not scan a skills folder inside the current project", () => {
    rmSync(join(f().home, ".kit"), { recursive: true, force: true });
    writeFileSync(
      join(f().bin, "npm"),
      `#!/bin/sh\necho "$PWD" >> '${f().calls}'\ncase "$1" in\n  audit) echo '${AUDIT}'; exit 1;;\n  outdated) echo '{}'; exit 0;;\nesac\nexit 0\n`,
    );
    const project = join(f().home, "project");
    const scripts = join(project, ".claude", "skills", "projskill", "scripts");
    mkdirSync(join(scripts, "node_modules"), { recursive: true });
    writeFileSync(join(scripts, "package.json"), '{"dependencies":{"axe-core":"4.10.3"}}');
    writeFileSync(join(scripts, "package-lock.json"), LOCKFILE);
    writeFileSync(f().calls, "");
    const r = spawnSync(process.execPath, [CLI, "hooks", "context"], {
      cwd: project,
      encoding: "utf8",
      env: {
        ...process.env,
        HOME: f().home,
        USERPROFILE: f().home,
        PATH: f().bin + delimiter + (process.env.PATH ?? ""),
      },
    });
    assert.equal(r.status, 0);
    assert.doesNotMatch(readFileSync(f().calls, "utf8"), /projskill/);
  });
});

declare("kit hooks context in air gap", (f) => {
  it("starts neither npm command with an empty cache", () => {
    const { home, run, npmCalls } = f();
    assert.equal(run({ KIT_AIRGAP: "1" }).status, 0);
    writeFileSync(join(home, ".kit.toml"), "[air_gap]\nenabled = true\n");
    assert.equal(run().status, 0);
    assert.equal(npmCalls(), 0);
    assert.equal(existsSync(join(home, ".kit", "skill-deps-watch.json")), false);
    rmSync(join(home, ".kit.toml"));
  });

  it("reports a fresh cached finding and leaves it untouched when the lockfile changes", () => {
    const { home, run, npmCalls, lockfile } = f();
    const cache = join(home, ".kit", "skill-deps-watch.json");
    assert.match(run().stdout, /1 known vulnerability \(1 high\) in axe-core/);
    assert.equal(npmCalls(), 2);
    const before = readFileSync(cache, "utf8");
    writeFileSync(join(home, ".kit.toml"), "[air_gap]\nenabled = true\n");
    assert.match(run().stdout, /1 known vulnerability \(1 high\) in axe-core/);
    writeFileSync(lockfile, LOCKFILE + "\n");
    assert.doesNotMatch(run().stdout, /known vulnerability/);
    assert.equal(npmCalls(), 2);
    assert.equal(readFileSync(cache, "utf8"), before);
  });
});
