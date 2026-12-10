import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { WRAPPER_MARKER } from "./kit-wrapper.js";
import { getKitVersionSync } from "./update-check.js";
import {
  commandIncludesSubcommand,
  expandHomePath,
  hookCommandProblems,
  isHomeKitWrapper,
} from "./agent-config-hook-liveness.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const q = (s: string) => `"${s}"`;

describe("commandIncludesSubcommand", () => {
  it("finds the subcommand as its own argument, including after a quoted path with spaces", () => {
    assert.equal(
      commandIncludesSubcommand(`${q("/opt/my tools/kit")} gate-bash`, "gate-bash"),
      true,
    );
    assert.equal(commandIncludesSubcommand("/usr/bin/kit gate-bash-extra", "gate-bash"), false);
    assert.equal(commandIncludesSubcommand("/usr/bin/kit gate-fs", "gate-bash"), false);
  });
});

describe("expandHomePath", () => {
  it("expands every home spelling a hook command uses, and nothing else", () => {
    for (const form of ["~", "$HOME", "${HOME}"]) assert.equal(expandHomePath(form), homedir());
    for (const form of ["~/x", "$HOME/x", "${HOME}/x"]) {
      assert.equal(expandHomePath(form), join(homedir(), "x"));
    }
    assert.equal(expandHomePath("/abs/~/x"), "/abs/~/x");
    assert.equal(expandHomePath("~user/x"), "~user/x");
  });
});

describe("hookCommandProblems", () => {
  it("rejects bare `kit` and non-absolute executables, which non-login shells cannot resolve", () => {
    assert.match(hookCommandProblems("kit gate-bash").join(), /bare `kit`/);
    assert.match(hookCommandProblems("exec kit gate-bash").join(), /bare `kit`/);
    assert.match(hookCommandProblems("node dist/cli.js gate-bash").join(), /non-absolute/);
    assert.match(hookCommandProblems("").join(), /empty hook command/);
  });

  it("reports a missing target, and a node command whose kit CLI is missing", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-hook-liveness-"));
    try {
      assert.match(hookCommandProblems(q(join(dir, "nope"))).join(), /missing or not executable/);
      const cmd = `${q(process.execPath)} ${q(join(dir, "missing-cli.js"))} gate-bash`;
      assert.match(hookCommandProblems(cmd).join(), /kit CLI missing/);
    } finally {
      rmTemp(dir);
    }
  });

  it("accepts an absolute node plus an existing kit CLI", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-hook-liveness-"));
    try {
      const cli = join(dir, "cli.js");
      writeFileSync(cli, "");
      assert.deepEqual(hookCommandProblems(`${q(process.execPath)} ${q(cli)} gate-bash`), []);
    } finally {
      rmTemp(dir);
    }
  });

  it("recognises home-relative kit wrappers and ignores hardcoded user paths", () => {
    assert.equal(isHomeKitWrapper("$HOME/.kit/bin/kit"), true);
    assert.equal(isHomeKitWrapper("~/.kit/bin/kit"), true);
    assert.equal(isHomeKitWrapper("${HOME}/.kit/bin/kit"), true);
    assert.equal(isHomeKitWrapper("%USERPROFILE%\\.kit\\bin\\kit.cmd"), true);
    assert.equal(isHomeKitWrapper("/root/.kit/bin/kit"), false);
    assert.equal(isHomeKitWrapper("/Users/someone/.kit/bin/kit"), false);
  });

  it("flags a /root path only when /root is not this machine's home", () => {
    const problems = hookCommandProblems("/root/.kit/bin/kit gate-bash").join();
    if (homedir() === "/root") assert.doesNotMatch(problems, /root\/container path/);
    else assert.match(problems, /root\/container path/);
  });

  it("reports a malformed kit-managed wrapper", { skip: process.platform === "win32" }, () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-hook-liveness-"));
    try {
      const wrapper = join(dir, "kit");
      writeFileSync(wrapper, `#!/bin/sh\n${WRAPPER_MARKER}\necho broken\n`, { mode: 0o755 });
      assert.match(hookCommandProblems(`${q(wrapper)} gate-bash`).join(), /wrapper is malformed/);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("hook wrapper version drift (BH-13)", () => {
  /** A managed wrapper whose target kit sits in a fake global install of `version`. */
  function wrapperTo(dir: string, version: string | null): string {
    const pkg = join(dir, "lib", "node_modules", "sandstream-kit");
    mkdirSync(join(pkg, "dist"), { recursive: true });
    if (version !== null) {
      writeFileSync(join(pkg, "package.json"), JSON.stringify({ name: "sandstream-kit", version }));
    }
    const cli = join(pkg, "dist", "cli.js");
    writeFileSync(cli, "");
    const wrapper = join(dir, "kit");
    writeFileSync(
      wrapper,
      `#!/bin/sh\n${WRAPPER_MARKER}\nexec ${q(process.execPath)} ${q(cli)} "$@"\n`,
      { mode: 0o755 },
    );
    return wrapper;
  }

  it(
    "reports a wrapper whose kit is a different version than the running one",
    { skip: process.platform === "win32" },
    () => {
      const dir = mkdtempSync(join(tmpdir(), "kit-hook-drift-"));
      try {
        const wrapper = wrapperTo(dir, "0.0.1");
        const problems = hookCommandProblems(`${q(wrapper)} gate-bash`).join();
        assert.match(problems, /runs kit 0\.0\.1/);
        assert.match(
          problems,
          new RegExp(`this kit is ${getKitVersionSync().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`),
        );
        assert.match(problems, /kit agent-config/);
      } finally {
        rmTemp(dir);
      }
    },
  );

  it(
    "is quiet when the versions match, and when the target's version cannot be read",
    { skip: process.platform === "win32" },
    () => {
      const dir = mkdtempSync(join(tmpdir(), "kit-hook-drift-"));
      try {
        assert.deepEqual(
          hookCommandProblems(`${q(wrapperTo(dir, getKitVersionSync()))} gate-bash`),
          [],
        );
        rmTemp(join(dir, "lib"));
        assert.deepEqual(hookCommandProblems(`${q(wrapperTo(dir, null))} gate-bash`), []);
      } finally {
        rmTemp(dir);
      }
    },
  );
});
