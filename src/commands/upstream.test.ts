import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { cmdUpstream, describeRow, describeRuntime, safeMessage } from "./upstream.js";

const ESC = String.fromCharCode(27);

describe("kit upstream output carries no terminal control characters", () => {
  it("cleans a package row whose label, package, manifest and detail came from a repository", () => {
    const lines = describeRow({
      id: "acme",
      label: `Acme${ESC}[2J`,
      package: `acme${ESC}[31m`,
      manifest: `web${ESC}]0;x/package.json`,
      installed: "1.0.0",
      installedSource: "package-lock.json",
      range: "^1.0.0",
      latest: "1.1.0",
      bump: "minor",
      verdict: "upgrade available",
      notes: [{ tag: `v1${ESC}[2J`, url: "u", line: `- deprecated${ESC}[2J`, keyword: "deprecat" }],
      notesAvailable: true,
      detail: `bad${ESC}[2J`,
    });
    assert.ok(
      lines.every(
        (l) =>
          !l.includes(ESC.concat("[2J")) &&
          !l.includes(`${ESC}]0`) &&
          !l.includes(`${ESC}[31m${"acme"}`),
      ),
    );
    assert.ok(lines.join("\n").includes("acme"));
  });

  it("cleans a runtime row", () => {
    const lines = describeRuntime({
      id: "node",
      label: `Node${ESC}[2J`,
      installed: "22.0.0",
      declared: `22${ESC}[2J`,
      declaredFrom: `.nvmrc${ESC}`,
      latest: "22.1.0",
      verdict: "security release available",
      evidence: [`line${ESC}[2J`],
      detail: `d${ESC}[2J`,
    });
    assert.ok(lines.every((l) => !l.includes(`${ESC}[2J`)));
  });

  it("cleans an error message", () => {
    assert.ok(!safeMessage(new Error(`[upstream.bad${ESC}[2J] must be a table`)).includes(ESC));
    assert.equal(safeMessage("plain"), "plain");
  });
});

it("reports an unverified configured tool refresh without changing upstream enforcement", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-upstream-tool-"));
  const cwd = process.cwd();
  const argv = process.argv;
  const { KIT_AIRGAP, KIT_READ_ONLY } = process.env;
  t.after(() => {
    process.chdir(cwd);
    process.argv = argv;
    if (KIT_AIRGAP === undefined) delete process.env.KIT_AIRGAP;
    else process.env.KIT_AIRGAP = KIT_AIRGAP;
    if (KIT_READ_ONLY === undefined) delete process.env.KIT_READ_ONLY;
    else process.env.KIT_READ_ONLY = KIT_READ_ONLY;
    rmSync(root, { recursive: true, force: true });
  });
  process.chdir(root);
  process.argv = [process.execPath, "kit", "upstream", "check", "--json", "--enforce"];
  delete process.env.KIT_READ_ONLY;
  delete process.env.KIT_AIRGAP;
  writeFileSync(
    join(root, ".kit.toml"),
    'version = 1\n[tools]\n"aqua:aquasecurity/trivy" = "0.76.2"\n',
  );
  const lines: string[] = [];
  t.mock.method(console, "log", (line: string) => lines.push(line));
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({}));

  assert.equal(await cmdUpstream(), true);
  const report = JSON.parse(lines.join("\n"));
  assert.equal(report.ok, true);
  assert.deepEqual(report.rows, []);
  assert.deepEqual(report.runtimes, []);
  assert.deepEqual(
    report.toolAdvisories.map(
      ({ name, evidenceStatus }: { name: string; evidenceStatus: string }) => [
        name,
        evidenceStatus,
      ],
    ),
    [
      ["mise Aqua Trivy identity", "unsupported"],
      ["mise Aqua Trivy advisories", "unsupported"],
    ],
  );
  assert.equal(fetch.mock.callCount(), 0);
});
