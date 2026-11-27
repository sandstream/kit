import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { delimiter, join } from "node:path";
import { it } from "node:test";
import { fileURLToPath } from "node:url";
import { auditFixture } from "./audit-concurrency.test-support.js";

it(
  "keeps a high finding and rejects a clean exit when the npm package inventory is unverified",
  { skip: process.platform === "win32" ? "The test shim uses a POSIX shebang." : false },
  (t) => {
    const { project, env } = auditFixture(t);
    const bin = join(project, "bin");
    const report = join(project, "audit.json");
    mkdirSync(bin);
    writeFileSync(
      join(bin, "npm"),
      `#!${process.execPath}\nconst fs = require('node:fs'); process.stdout.write(fs.readFileSync(process.argv[2] === 'audit' ? process.env.KIT_AUDIT_TEST_REPORT : 'unknown')); process.exitCode = Number(process.env.KIT_AUDIT_TEST_EXIT);\n`,
      { mode: 0o700 },
    );
    const lock = join(project, "package-lock.json");
    const run = (high: number, version?: string, empty = false) => {
      writeFileSync(
        lock,
        JSON.stringify({
          lockfileVersion: 3,
          packages: empty ? { "": {} } : { "": {}, "node_modules/example": { version } },
        }),
      );
      writeFileSync(
        report,
        JSON.stringify({
          auditReportVersion: 2,
          metadata: {
            vulnerabilities: { info: 0, low: 0, moderate: 0, high, critical: 0, total: high },
            dependencies: { total: empty ? 0 : 1 },
          },
          vulnerabilities:
            high === 0
              ? {}
              : {
                  example: {
                    name: "example",
                    severity: "high",
                    via: [
                      {
                        severity: "high",
                        source: 5,
                        url: "https://github.com/advisories/GHSA-abcd-efgh-jklm",
                      },
                    ],
                  },
                },
        }),
      );
      return spawnSync(
        process.execPath,
        [fileURLToPath(new URL("../scripts/npm-audit-gate.mjs", import.meta.url))],
        {
          cwd: project,
          env: {
            ...env,
            PATH: bin + delimiter + (env.PATH ?? ""),
            KIT_AUDIT_TEST_REPORT: report,
            KIT_AUDIT_TEST_EXIT: String(high),
          },
          encoding: "utf8",
        },
      );
    };
    assert.equal(run(0, undefined, true).status, 0);
    const unobserved = run(0, "1.0.0");
    assert.equal(unobserved.status, 1);
    assert.match(unobserved.stderr, /complete registry request/i);
    const clean = run(0);
    assert.equal(clean.status, 1);
    assert.match(clean.stderr, /coverage unverified/i);
    const positive = run(1);
    assert.equal(positive.status, 1);
    assert.match(positive.stderr, /1 high/);
    assert.match(positive.stderr, /coverage unverified/i);
  },
);

it(
  "refuses the CI audit and the baseline writer without starting npm in air gap",
  { skip: process.platform === "win32" ? "The test shim uses a POSIX shebang." : false },
  (t) => {
    const { project, env } = auditFixture(t);
    const bin = join(project, "bin");
    const marker = join(project, "audit-started");
    const baseline = join(project, ".kit", "advisories.json");
    const original = '{ "advisories": {} }\n';
    mkdirSync(bin);
    mkdirSync(join(project, ".kit"));
    writeFileSync(
      join(bin, "npm"),
      `#!${process.execPath}\nrequire('node:fs').writeFileSync(${JSON.stringify(marker)}, '');\n`,
      { mode: 0o700 },
    );
    writeFileSync(join(project, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{}}}');
    writeFileSync(join(project, ".kit.toml"), "version = 1\n[air_gap]\nenabled = true\n");
    writeFileSync(baseline, original);
    const options = {
      cwd: project,
      env: { ...env, PATH: bin + delimiter + (env.PATH ?? ""), KIT_AIRGAP: "0" },
      encoding: "utf8" as const,
      timeout: 15_000,
    };

    const gate = spawnSync(
      process.execPath,
      [fileURLToPath(new URL("../scripts/npm-audit-gate.mjs", import.meta.url))],
      options,
    );
    assert.ifError(gate.error);
    assert.equal(gate.status, 1, gate.stderr + gate.stdout);
    assert.match(gate.stderr, /coverage unverified: .*air-gap/i);

    const accept = spawnSync(
      process.execPath,
      [fileURLToPath(new URL("./cli.js", import.meta.url)), "security", "advisories", "--accept"],
      options,
    );
    assert.ifError(accept.error);
    assert.equal(accept.status, 1, accept.stderr + accept.stdout);
    assert.match(accept.stderr, /audit could not run: .*air-gap/i);
    assert.equal(readFileSync(baseline, "utf8"), original);
    assert.equal(existsSync(marker), false);
  },
);
