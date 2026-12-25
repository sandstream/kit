import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  writeFileSync,
  readFileSync,
  readdirSync,
  linkSync,
  statSync,
  mkdirSync,
  existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hookCommandProblems } from "./agent-config-hook-liveness.js";
import {
  gateEntryBeside,
  generateKitWrapper,
  generateKitCmdWrapper,
  wrapperPathDirs,
  ensureKitWrapper,
  kitWrapperPath,
  kitCmdWrapperPath,
  WRAPPER_MARKER,
  type WrapperSpec,
} from "./kit-wrapper.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const SPEC: WrapperSpec = {
  nodePath: "/opt/node22/bin/node",
  cliPath: "/usr/lib/kit/dist/cli.js",
  miseShimsDir: "/home/agent/.local/share/mise/shims",
  npmGlobalBin: "/home/agent/.npm-global/bin",
};

describe("generateKitWrapper", () => {
  it("emits POSIX sh with marker, PATH activation, and an absolute exec line", () => {
    const script = generateKitWrapper(SPEC);
    assert.match(script, /^#!\/bin\/sh\n/);
    assert.ok(script.includes(WRAPPER_MARKER));
    assert.ok(
      script.includes(
        'export PATH="/home/agent/.local/share/mise/shims:/home/agent/.npm-global/bin:$PATH"',
      ),
      "prepends mise shims + npm global bin",
    );
    assert.ok(
      script.includes('exec "/opt/node22/bin/node" "/usr/lib/kit/dist/cli.js" "$@"'),
      "exec's the real kit by absolute node + cli.js",
    );
    assert.ok(
      script.includes(
        "[kit] hook cannot start: node binary missing or not executable: /opt/node22/bin/node",
      ),
      "explains stale node paths instead of surfacing only exit 127",
    );
    assert.ok(
      script.includes("[kit] fix: open a normal terminal in this repo and run: kit agent-config"),
      "prints the remediation command",
    );
  });

  it("omits the mise shims dir when mise is absent", () => {
    const script = generateKitWrapper({ ...SPEC, miseShimsDir: undefined });
    assert.ok(!script.includes("mise/shims"));
    assert.ok(script.includes('export PATH="/home/agent/.npm-global/bin:$PATH"'));
  });

  it("emits a Windows .cmd shim that sets PATH (;-joined) and runs node + cli.js", () => {
    const cmd = generateKitCmdWrapper(SPEC);
    assert.match(cmd, /^@echo off\r\n/, "cmd shim starts with @echo off + CRLF");
    assert.ok(cmd.includes(WRAPPER_MARKER.replace(/^# /, "")), "carries the managed marker");
    assert.ok(
      cmd.includes(
        'set "PATH=/home/agent/.local/share/mise/shims;/home/agent/.npm-global/bin;%PATH%"',
      ),
      "prepends the tool dirs with the Windows ';' separator",
    );
    assert.ok(
      cmd.includes('"/opt/node22/bin/node" "/usr/lib/kit/dist/cli.js" %*'),
      "runs the real kit via node + cli.js, forwarding %*",
    );
  });

  it("the assembled PATH resolves kit even from a non-login shell PATH", () => {
    // Simulate the stripped PATH a container/CI hook shell sees: it has neither
    // the mise shims nor the npm global bin, so a bare `kit` would not resolve.
    const nonLoginPath = "/usr/bin:/bin";
    assert.ok(
      !nonLoginPath.split(":").includes(SPEC.npmGlobalBin!),
      "precondition: npm global bin is NOT on the non-login PATH",
    );
    // The wrapper prepends its dirs ahead of the inherited PATH.
    const effective = [...wrapperPathDirs(SPEC), ...nonLoginPath.split(":")];
    assert.ok(
      effective.includes(SPEC.npmGlobalBin!),
      "wrapper PATH now contains the dir a global `kit` install lives in",
    );
    assert.ok(effective.includes(SPEC.miseShimsDir!), "and the mise shims dir");
  });
});

describe("ensureKitWrapper", () => {
  it("writes a 0755 managed wrapper, then is idempotent", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-wrap-"));
    try {
      const r1 = ensureKitWrapper({
        home,
        nodePath: SPEC.nodePath,
        cliPath: SPEC.cliPath,
        miseShimsDir: SPEC.miseShimsDir,
        npmGlobalBin: SPEC.npmGlobalBin,
      });
      assert.equal(r1.action, "written");
      assert.equal(r1.path, kitWrapperPath(home));
      assert.ok(readFileSync(r1.path, "utf-8").includes(WRAPPER_MARKER));
      if (process.platform === "win32") {
        // NTFS ignores POSIX mode bits, so 0o755 is meaningless there. What
        // makes kit runnable from cmd/PowerShell is the kit.cmd companion. #43.
        assert.ok(existsSync(kitCmdWrapperPath(home)), "emits a kit.cmd shim on Windows");
        assert.ok(
          readFileSync(kitCmdWrapperPath(home), "utf-8").includes(WRAPPER_MARKER),
          "the .cmd shim is kit-managed",
        );
      } else {
        const mode = statSync(r1.path).mode & 0o777;
        assert.equal(mode, 0o755);
      }

      const r2 = ensureKitWrapper({
        home,
        nodePath: SPEC.nodePath,
        cliPath: SPEC.cliPath,
        miseShimsDir: SPEC.miseShimsDir,
        npmGlobalBin: SPEC.npmGlobalBin,
      });
      assert.equal(r2.action, "unchanged");
    } finally {
      rmTemp(home);
    }
  });

  it("updates when the resolved node/cli path changes", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-wrap-"));
    try {
      ensureKitWrapper({ home, nodePath: SPEC.nodePath, cliPath: SPEC.cliPath });
      const r = ensureKitWrapper({ home, nodePath: "/new/node", cliPath: SPEC.cliPath });
      assert.equal(r.action, "updated");
      assert.ok(readFileSync(r.path, "utf-8").includes('exec "/new/node"'));
    } finally {
      rmTemp(home);
    }
  });

  it("never clobbers an unmanaged ~/.kit/bin/kit", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-wrap-"));
    try {
      const path = kitWrapperPath(home);
      mkdirSync(join(home, ".kit", "bin"), { recursive: true });
      const userOwn = "#!/bin/sh\necho 'my own kit shim'\n";
      writeFileSync(path, userOwn);
      const r = ensureKitWrapper({ home, nodePath: SPEC.nodePath, cliPath: SPEC.cliPath });
      assert.equal(r.action, "unmanaged");
      assert.equal(readFileSync(path, "utf-8"), userOwn, "user's file is untouched");
    } finally {
      rmTemp(home);
    }
  });

  it("skips cleanly when the cli.js path cannot be resolved", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-wrap-"));
    const prevArgv = process.argv[1];
    try {
      // @ts-expect-error simulate a runtime with no resolvable entrypoint
      process.argv[1] = undefined;
      const r = ensureKitWrapper({ home, cliPath: undefined });
      assert.equal(r.action, "skipped");
    } finally {
      process.argv[1] = prevArgv;
      rmTemp(home);
    }
  });
});

describe("ensureKitWrapper run from a checkout", () => {
  // A temp dir with a `.git`, standing for a development checkout or a temporary worktree.
  const fixture = (t: { after: (fn: () => void) => void }) => {
    const root = mkdtempSync(join(tmpdir(), "kit-wrap-takeover-"));
    t.after(() => rmTemp(root));
    const home = join(root, "home");
    const checkout = join(root, "wt", "dist", "cli.js");
    mkdirSync(join(root, "wt", ".git"), { recursive: true });
    mkdirSync(dirname(checkout), { recursive: true });
    writeFileSync(checkout, "");
    const other = join(root, "main", "dist", "cli.js");
    mkdirSync(dirname(other), { recursive: true });
    writeFileSync(other, "");
    return { home, checkout, other };
  };
  const asRunning = (t: { after: (fn: () => void) => void }, entry: string) => {
    const prev = process.argv[1];
    const prevDev = process.env.KIT_WRAPPER_ALLOW_DEV;
    process.argv[1] = entry;
    delete process.env.KIT_WRAPPER_ALLOW_DEV;
    t.after(() => {
      process.argv[1] = prev;
      if (prevDev === undefined) delete process.env.KIT_WRAPPER_ALLOW_DEV;
      else process.env.KIT_WRAPPER_ALLOW_DEV = prevDev;
    });
  };
  // An installed kit in a global bin dir wins over both, by design (#509); this pins the checkout case.
  const installedKit = ["/usr/local/bin/kit", "/opt/homebrew/bin/kit"].some((p) => existsSync(p));

  it("does not repoint a working wrapper at the checkout running it", (t) => {
    if (installedKit) return t.skip("an installed kit on this machine wins over both");
    const { home, checkout, other } = fixture(t);
    const before = generateKitWrapper({ nodePath: process.execPath, cliPath: other });
    mkdirSync(dirname(kitWrapperPath(home)), { recursive: true });
    writeFileSync(kitWrapperPath(home), before, { mode: 0o755 });
    asRunning(t, checkout);

    const r = ensureKitWrapper({ home });
    assert.equal(r.action, "kept");
    assert.match(r.detail, /KIT_WRAPPER_ALLOW_DEV=1/);
    assert.equal(readFileSync(kitWrapperPath(home), "utf-8"), before, "the wrapper is untouched");
    assert.equal(
      existsSync(kitCmdWrapperPath(home)),
      false,
      "and no .cmd shim is written beside it",
    );

    process.env.KIT_WRAPPER_ALLOW_DEV = "1";
    const pinned = ensureKitWrapper({ home });
    assert.equal(pinned.action, "updated");
    assert.ok(readFileSync(kitWrapperPath(home), "utf-8").includes(checkout));
  });

  it("repoints a wrapper whose kit is gone, so a deleted checkout heals", (t) => {
    if (installedKit) return t.skip("an installed kit on this machine wins over both");
    const { home, checkout } = fixture(t);
    const gone = join(dirname(home), "deleted-worktree", "dist", "cli.js");
    mkdirSync(dirname(kitWrapperPath(home)), { recursive: true });
    writeFileSync(
      kitWrapperPath(home),
      generateKitWrapper({ nodePath: process.execPath, cliPath: gone }),
      { mode: 0o755 },
    );
    asRunning(t, checkout);

    const r = ensureKitWrapper({ home });
    assert.equal(r.action, "updated");
    assert.ok(readFileSync(kitWrapperPath(home), "utf-8").includes(checkout));
  });
});

describe("the wrapper sends gate verbs to the slim gate.js", () => {
  const stub = (dir: string, name: string) => {
    const path = join(dir, name);
    writeFileSync(path, `process.stdout.write(${JSON.stringify(name)} + " " + process.argv[2]);\n`);
    return path;
  };

  it("names gate.js only next to a real cli.js", () => {
    const dist = join(dirname(fileURLToPath(import.meta.url)));
    assert.equal(gateEntryBeside(join(dist, "cli.js")), join(dist, "gate.js"));
    assert.equal(gateEntryBeside("/nonexistent/dist/cli.js"), undefined);
    assert.equal(generateKitWrapper(SPEC).includes("case "), false, "no gate.js, no dispatch");
  });

  it("runs gate.js for a gate verb, the CLI for the rest and when gate.js is gone", (t) => {
    if (process.platform === "win32") return t.skip("the POSIX wrapper needs sh");
    const dir = mkdtempSync(join(tmpdir(), "kit-wrapper-gate-"));
    t.after(() => rmTemp(dir));
    const spec = {
      nodePath: process.execPath,
      cliPath: stub(dir, "cli.js"),
      gatePath: stub(dir, "gate.js"),
    };
    const wrapper = join(dir, "kit");
    writeFileSync(wrapper, generateKitWrapper(spec), { mode: 0o755 });
    const run = (verb: string) => spawnSync("sh", [wrapper, verb], { encoding: "utf-8" }).stdout;
    assert.equal(run("gate-env"), "gate.js gate-env");
    assert.equal(run("gate-limits"), "gate.js gate-limits");
    assert.equal(run("gate-mcp"), "gate.js gate-mcp");
    assert.equal(run("status"), "cli.js status");
    // The wrapper's readers still find the CLI line, not the gate line.
    assert.deepEqual(hookCommandProblems(`"${wrapper}" gate-bash`), []);
    rmTemp(spec.gatePath);
    assert.equal(run("gate-bash"), "cli.js gate-bash");
  });
});

describe("the wrapper is never empty while it is rewritten", () => {
  const made = (t: { after: (fn: () => void) => void }) => {
    const home = mkdtempSync(join(tmpdir(), "kit-wrapper-swap-"));
    t.after(() => rmTemp(home));
    ensureKitWrapper({ home, cliPath: "/x/old/cli.js" });
    return { home, path: kitWrapperPath(home) };
  };

  it("replaces the file in one step, so a hook reads the old one or the new one", (t) => {
    const { home, path } = made(t);
    const held = join(home, "held"); // the file a hook opened before the rewrite
    linkSync(path, held);
    assert.equal(ensureKitWrapper({ home, cliPath: "/x/new/cli.js" }).action, "updated");
    assert.match(readFileSync(held, "utf-8"), /old/);
    assert.match(readFileSync(path, "utf-8"), /new/);
    assert.deepEqual(
      readdirSync(dirname(path)).filter((name) => name.endsWith(".tmp")),
      [],
    );
  });

  it("writes an empty wrapper again: it would pass every gate", (t) => {
    const { home, path } = made(t);
    writeFileSync(path, "");
    assert.equal(ensureKitWrapper({ home, cliPath: "/x/new/cli.js" }).action, "written");
    assert.ok(readFileSync(path, "utf-8").includes(WRAPPER_MARKER));
  });
});
