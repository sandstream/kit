/**
 * The negative controls, asserted against the real CLI.
 *
 * `controlHarmlessCommandAllowed` is not a courtesy test: it is what makes the refusal mean
 * something. A gate that refuses everything would pass the first control while being an outage, so
 * the pair is asserted together or neither claim holds.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  controlUnverifiableInstall,
  controlHarmlessCommandAllowed,
  proveFloor,
} from "./usage-prove.js";
import { NEGATIVE_CONTROL_SESSION } from "./usage-prove-env.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("the negative controls", () => {
  it("refuse an install whose target cannot be resolved", () => {
    const ctl = controlUnverifiableInstall();
    assert.equal(ctl.verdict, "refused", ctl.observed);
    assert.equal(ctl.ok, true);
  });

  it("and still allow a command that installs nothing — or the first control proves nothing", () => {
    const ctl = controlHarmlessCommandAllowed();
    assert.equal(ctl.verdict, "allowed", ctl.observed);
    assert.equal(ctl.ok, true);
  });
});

describe("the env-write gate controls in the floor proof", () => {
  it("are part of the floor proof", () => {
    const names = proveFloor().controls.map((c) => c.name);
    assert.ok(
      names.some((n) => /env-write gate refuses/.test(n)),
      names.join(" | "),
    );
    assert.ok(
      names.some((n) => /env-write gate allows/.test(n)),
      names.join(" | "),
    );
  });
});

it("proves staged commits without using the caller's Kit wrapper or Git configuration", (t) => {
  if (process.platform === "win32") return t.skip("the Git proof uses POSIX sh hooks");
  const fixture = mkdtempSync(join(tmpdir(), "kit-git-proof-isolation-"));
  t.after(() => rmTemp(fixture));
  const home = join(fixture, "home");
  const wrapperDir = join(home, ".kit", "bin");
  const external = join(fixture, "other-hooks");
  const templates = join(fixture, "templates");
  const templateHooks = join(templates, "hooks");
  const temp = join(fixture, "temp");
  for (const dir of [wrapperDir, external, templateHooks, temp])
    mkdirSync(dir, { recursive: true });
  const wrapper = join(wrapperDir, "kit");
  const hook = join(external, "pre-commit");
  const wrapperBody = "#!/bin/sh\nexit 49\n";
  const hookBody = "#!/bin/sh\nexit 50\n";
  writeFileSync(wrapper, wrapperBody, { mode: 0o700 });
  writeFileSync(hook, hookBody, { mode: 0o700 });
  writeFileSync(join(templateHooks, "pre-commit"), "#!/bin/sh\nexit 51\n", { mode: 0o700 });
  const config = join(home, ".gitconfig");
  writeFileSync(config, `[core]\n\thooksPath = "${external}"\n`);
  const moduleUrl = JSON.stringify(new URL("./usage-prove.js", import.meta.url).href);
  const command = `import { proveFloor } from ${moduleUrl}; console.log(JSON.stringify(proveFloor()));`;
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", command], {
    cwd: fixture,
    env: {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      TMPDIR: temp,
      KIT_NO_UPDATE_CHECK: "1",
      GIT_CONFIG_GLOBAL: config,
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "core.hooksPath",
      GIT_CONFIG_VALUE_0: external,
      GIT_TEMPLATE_DIR: templates,
    },
    encoding: "utf8",
    timeout: 90_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const { controls } = JSON.parse(result.stdout) as ReturnType<typeof proveFloor>;
  assert.deepEqual(
    controls.slice(-2).map(({ name, ok, observed }) => ({ name, ok, observed })),
    [
      {
        name: "pre-commit refuses a staged credential",
        ok: true,
        observed: "refused, 0 commits",
      },
      {
        name: "and lets a clean commit through",
        ok: true,
        observed: "committed (1)",
      },
    ],
  );
  assert.equal(readFileSync(wrapper, "utf8"), wrapperBody);
  assert.equal(readFileSync(hook, "utf8"), hookBody);
  assert.deepEqual(readdirSync(external), ["pre-commit"]);
  assert.deepEqual(
    readdirSync(temp).filter((name) => name.startsWith("kit-prove-")),
    [],
  );
});

describe("the audit rows the controls leave", () => {
  it("are marked as kit's own controls, not an agent's refusals", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-control-rows-"));
    const before = process.cwd();
    process.chdir(dir);
    t.after(() => {
      process.chdir(before);
      rmTemp(dir);
    });
    proveFloor();
    const rows = readFileSync(join(dir, ".kit-audit.jsonl"), "utf-8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { operation: string; metadata?: { session_id?: string } });
    assert.deepEqual(rows.map((r) => r.operation).sort(), ["gate-bash", "gate-env"]);
    for (const r of rows) assert.equal(r.metadata?.session_id, NEGATIVE_CONTROL_SESSION);
  });
});
