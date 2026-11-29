import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { it, type TestContext } from "node:test";
import { checkBuiltBundleSecrets } from "./check-client-exposure.js";
import { securityCheckToJson } from "./check-run.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const DUMMY = "sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123";

function buildFixture(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), "kit-client-build-partial-"));
  t.after(() => rmTemp(root));
  mkdirSync(join(root, "dist"));
  mkdirSync(join(root, "build"));
  writeFileSync(join(root, "package.json"), JSON.stringify({ devDependencies: { vite: "^5" } }));
  writeFileSync(join(root, "build", "plain.js"), "export const fixture = true;\n");
  return root;
}

type BuildRead = (
  buffer: Buffer,
  offset: number,
  length: number,
  position: number,
) => Promise<{ bytesRead: number; buffer: Buffer }>;

function mockBuildRead(t: TestContext, path: string, read: BuildRead): () => void {
  const open = fs.open;
  const mock = t.mock.method(fs, "open", async (...args: Parameters<typeof open>) => {
    const handle = await open(...args);
    if (typeof args[0] === "string" && relative(path, args[0]) === "") {
      t.mock.method(handle, "read", read);
    }
    return handle;
  });
  syncBuiltinESMExports();
  return () => {
    mock.mock.restore();
    syncBuiltinESMExports();
  };
}

for (const withFinding of [false, true]) {
  const finding = withFinding ? "with a prior finding" : "without a finding";
  it(`reports a selected directory loss ${finding}`, async (t) => {
    const root = buildFixture(t);
    const file = "dist/main.js";
    const source = withFinding ? `// Test fixture.\nconst value = "${DUMMY}";\n` : "// Clean.\n";
    writeFileSync(join(root, file), source);
    const lost = join(root, "build");
    const access = fs.access;
    let selected = false;
    const mock = t.mock.method(fs, "access", async (...args: Parameters<typeof access>) => {
      await access(...args);
      const path = args[0];
      if (typeof path === "string" && relative(lost, path) === "") {
        selected = true;
        rmSync(lost, { recursive: true });
      }
    });
    syncBuiltinESMExports();
    try {
      const report = securityCheckToJson(await checkBuiltBundleSecrets(root));
      assert.equal(selected, true);
      assert.equal(report.status, "fail");
      assert.equal(report.didNotRun, true);
      assert.equal(report.scanIncomplete, true);
      assert.equal(report.evidenceStatus, "partial");
      assert.match(report.detail, /\bbuild\b/);
      if (withFinding) {
        assert.equal(report.severity, "critical");
        assert.deepEqual(report.files, [file]);
        assert.deepEqual(report.findingSources, [
          {
            severity: "critical",
            evidence: { status: "located", locations: [{ file, line: 2, pattern: "stripe-key" }] },
          },
        ]);
      } else {
        assert.equal(report.severity, "medium");
        assert.equal(report.findingSources, undefined);
      }
      assert.doesNotMatch(JSON.stringify(report), /sk_live|WxYz123|preview/);
    } finally {
      mock.mock.restore();
      syncBuiltinESMExports();
    }
  });
}

it("retains archive byte evidence when a later archive window cannot be read", async (t) => {
  const root = buildFixture(t);
  const file = "dist/app.asar";
  const path = join(root, file);
  const body = `const value = "${DUMMY}";`;
  const header = JSON.stringify({ files: { "main.js": { size: body.length, offset: "0" } } });
  const prefix = Buffer.from([4, 0, 0, 0, 0, 0, 0, 0]);
  const archive = Buffer.concat([prefix, Buffer.from(header + body)]);
  writeFileSync(path, archive);
  // Start a second default ASAR window without writing a large fixture body.
  const windowSize = 4 * 1024 * 1024;
  truncateSync(path, windowSize + 32);

  let failed = false;
  const restore = mockBuildRead(t, path, async (buffer, offset, length, position) => {
    if (position !== 0) {
      failed = true;
      throw new Error("fixture archive read failed");
    }
    buffer.fill(0, offset, offset + length);
    archive.copy(buffer, offset, 0, Math.min(length, archive.length));
    return { bytesRead: length, buffer };
  });
  try {
    const report = securityCheckToJson(await checkBuiltBundleSecrets(root));
    assert.equal(failed, true);
    assert.equal(report.status, "fail");
    assert.equal(report.severity, "critical");
    assert.equal(report.didNotRun, true);
    assert.equal(report.scanIncomplete, true);
    assert.equal(report.evidenceStatus, "partial");
    assert.deepEqual(report.files, [file]);
    assert.deepEqual(report.findingSources, [
      {
        severity: "critical",
        evidence: { status: "missing", reported: [{ file, pattern: "stripe-key" }] },
        archiveEvidence: { file, byteOffset: archive.indexOf(DUMMY), pattern: "stripe-key" },
      },
    ]);
    assert.doesNotMatch(JSON.stringify(report), /sk_live|WxYz123|preview/);
  } finally {
    restore();
  }
});

for (const withFinding of [false, true]) {
  const interruption = withFinding ? "a read error after a finding" : "EOF after a clean prefix";
  it(`reports incomplete text coverage for ${interruption}`, async (t) => {
    const root = buildFixture(t);
    const file = "dist/main.js";
    const path = join(root, file);
    const head = withFinding ? `// Fixture.\r\n\r\nconst value = "${DUMMY}";\r\n` : "// Clean.\r\n";
    const prefix = Buffer.from(head);
    writeFileSync(path, head + "export const unseen = true;\r\n");

    let interrupted = false;
    const restore = mockBuildRead(t, path, async (buffer, offset, length, position) => {
      if (position === 0) {
        const bytesRead = prefix.copy(buffer, offset, 0, Math.min(length, prefix.length));
        return { bytesRead, buffer };
      }
      interrupted = true;
      if (withFinding) throw Object.assign(new Error("fixture text read failed"), { code: "EIO" });
      return { bytesRead: 0, buffer };
    });
    try {
      const report = securityCheckToJson(await checkBuiltBundleSecrets(root));
      assert.equal(interrupted, true);
      assert.equal(report.status, "fail");
      assert.equal(report.didNotRun, true);
      assert.equal(report.scanIncomplete, true);
      assert.equal(report.evidenceStatus, "partial");
      assert.match(report.detail, /dist\/main\.js/);
      if (withFinding) {
        assert.equal(report.severity, "critical");
        assert.deepEqual(report.files, [file]);
        assert.deepEqual(report.findingSources, [
          {
            severity: "critical",
            evidence: { status: "located", locations: [{ file, line: 3, pattern: "stripe-key" }] },
          },
        ]);
      } else {
        assert.equal(report.severity, "medium");
        assert.equal(report.findingSources, undefined);
      }
      assert.doesNotMatch(JSON.stringify(report), /sk_live|WxYz123|preview/);
    } finally {
      restore();
    }
  });
}
