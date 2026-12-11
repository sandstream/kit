/**
 * `kit check`'s Ollama and Remote API rows, read without a POSIX shell. They used to run
 * `sh -c "command -v ollama && ollama ps"` and `sh -c "ss … | grep … || netstat …"`. Windows has no
 * `sh`, so exec failed and the Ollama row said `not installed` even with Ollama installed, and the
 * Remote API row never checked anything (kit-research `all-code-is-slop-inverse-pyramid-vs-kit`,
 * the portability lint allowlist of #1294).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseListenerTable } from "./check-ai-devservers.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { gateStatus } from "./check-security.js";
import { checkServiceExposure, ollamaRow, remoteApiRow } from "./check-service-exposure.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("service exposure without a shell", () => {
  it(
    "finds an installed Ollama when PATH has no sh",
    {
      skip:
        process.platform === "win32" &&
        "the fake ollama is a shebang script, which Windows cannot run without a shell",
    },
    async () => {
      const bin = mkdtempSync(join(tmpdir(), "kit-no-sh-"));
      const saved = process.env.PATH;
      try {
        // A PATH with ollama and nothing else: no sh, ss or netstat, as on Windows.
        const ollama = join(bin, "ollama");
        writeFileSync(
          ollama,
          `#!${process.execPath}\nconsole.log("NAME ID SIZE PROCESSOR UNTIL");\n`,
        );
        chmodSync(ollama, 0o755);
        process.env.PATH = bin;
        const rows = await checkServiceExposure();
        const row = rows.find((r) => r.name === "Ollama");
        assert.ok(row, "an Ollama row");
        assert.notEqual(row.detail, "not installed", "Ollama is installed; only sh is missing");
        assert.notEqual(row.detail, "not running", "ollama ps succeeded");
      } finally {
        process.env.PATH = saved;
        rmTemp(bin);
      }
    },
  );
});

// Listener tables as each platform prints them; the old rows grepped `ss`/`netstat -tlnp` text.
const WINDOWS = [
  "  Proto  Local Address          Foreign Address        State",
  "  TCP    0.0.0.0:11434          0.0.0.0:0              LISTENING",
  "  TCP    127.0.0.1:3199         0.0.0.0:0              LISTENING",
].join("\r\n");
const MACOS = [
  "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)",
  "tcp4       0      0  127.0.0.1.11434        *.*                    LISTEN",
  "tcp46      0      0  *.3199                 *.*                    LISTEN",
].join("\n");
const LINUX_LAN =
  "LISTEN 0 4096 192.168.1.20:3199 0.0.0.0:*\nLISTEN 0 4096 127.0.0.1:3199 0.0.0.0:*";

describe("service exposure rows", () => {
  it("reads Windows and macOS listener tables", () => {
    const win = parseListenerTable(WINDOWS);
    assert.equal(ollamaRow("running", win).status, "warn");
    assert.equal(remoteApiRow(win).detail, "localhost only");
    const mac = parseListenerTable(MACOS);
    assert.equal(ollamaRow("running", mac).detail, "localhost only");
    assert.equal(remoteApiRow(mac).detail, "exposed on all interfaces (verify firewall)");
  });

  it("says not installed only when ollama is absent, and warns on a LAN bind beside loopback", () => {
    assert.equal(ollamaRow("absent", []).detail, "not installed");
    assert.equal(ollamaRow("stopped", []).detail, "not running");
    assert.equal(ollamaRow("running", null).detail, "could not check network exposure");
    assert.equal(ollamaRow("running", []).detail, "could not determine exposure");
    assert.equal(remoteApiRow([]).detail, "not running on port 3199");
    assert.equal(remoteApiRow(null).status, "skip");
    assert.equal(remoteApiRow(parseListenerTable(LINUX_LAN)).status, "warn");
  });
});

// kit-research `local-slm-harness-privacy-vs-kit`: a LAN bind said "could not determine exposure",
// and a 0.0.0.0 listener with no ollama on PATH (a container, a desktop app) said "not installed".
describe("Ollama exposure comes from the listening socket", () => {
  const LAN = parseListenerTable("LISTEN 0 4096 192.168.1.20:11434 0.0.0.0:*");
  const ALL = parseListenerTable("LISTEN 0 4096 0.0.0.0:11434 0.0.0.0:*");
  const LOOP = parseListenerTable("LISTEN 0 4096 127.0.0.1:11434 0.0.0.0:*");

  it("warns on a LAN-address bind", () => {
    for (const state of ["running", "stopped", "absent"] as const) {
      const row = ollamaRow(state, LAN);
      assert.equal(row.status, "warn", state);
      assert.equal(row.severity, "medium", state);
      assert.match(row.detail, /non-loopback address \(192\.168\.1\.20\)/, state);
    }
  });

  it("warns on a wildcard bind when ollama is not on PATH, and says the CLI is missing", () => {
    const row = ollamaRow("absent", ALL);
    assert.equal(row.status, "warn");
    assert.equal(row.severity, "medium");
    assert.match(row.detail, /exposed on all interfaces/);
    assert.match(row.detail, /ollama not on PATH/);
  });

  it("passes a loopback-only listener whatever the CLI says", () => {
    for (const state of ["running", "stopped", "absent"] as const) {
      assert.equal(ollamaRow(state, LOOP).status, "pass", state);
    }
  });

  it("warns on a LAN bind beside a loopback one", () => {
    const both = parseListenerTable(
      "LISTEN 0 4096 127.0.0.1:11434 0.0.0.0:*\nLISTEN 0 4096 10.0.0.5:11434 0.0.0.0:*",
    );
    assert.equal(ollamaRow("running", both).status, "warn");
  });
});

function exposureRows(...lines: string[]) {
  const listeners = parseListenerTable(lines.join("\n"));
  return [ollamaRow("running", listeners), remoteApiRow(listeners)].map(checkFindingEvidence);
}

describe("service exposure finding evidence", () => {
  it("reports one source per exposed default service port across wildcard address families", () => {
    const rows = exposureRows(
      "LISTEN 0 1024 0.0.0.0:11434 0.0.0.0:*",
      "LISTEN 0 1024 :::11434 :::*",
      "tcp6 0 0 :::3199 :::* LISTEN 500/fixture",
    );
    assert.deepEqual(
      rows.map(({ name }) => name),
      ["Ollama", "Remote API"],
    );
    for (const [index, pattern] of [
      "ollama-wildcard-listener",
      "remote-api-wildcard-listener",
    ].entries()) {
      const row = rows[index];
      assert.equal(row.status, "warn");
      assert.equal(gateStatus(row), "warn");
      assert.equal(row.severity, "medium");
      assert.equal(row.hasFindings, true);
      assert.deepEqual(row.findingSources, [
        { severity: "medium", evidence: { status: "missing", reported: [{ pattern }] } },
      ]);
    }
  });

  it("identifies specific non-loopback addresses without copying unrelated socket output", () => {
    const [ollama, api] = exposureRows(
      "LISTEN 0 1024 192.0.2.33:11434 0.0.0.0:*",
      'LISTEN 0 1024 [2001:db8::12]:3199 [::]:* users:(("unrelated-fixture-data"))',
    );
    for (const [row, rule] of [
      [ollama, "ollama"],
      [api, "remote-api"],
    ] as const) {
      assert.equal(row.status, "warn");
      assert.equal(row.hasFindings, true);
      assert.deepEqual(row.findingSources, [
        {
          severity: "medium",
          evidence: { status: "missing", reported: [{ pattern: `${rule}-non-loopback-listener` }] },
        },
      ]);
    }
    assert.doesNotMatch(JSON.stringify([ollama, api]), /unrelated-fixture-data/);
  });

  it("warns for both default ports when non-loopback and loopback listeners coexist in either order", () => {
    const lines = [
      "LISTEN 0 128 127.0.0.1:11434 0.0.0.0:*",
      "LISTEN 0 128 192.0.2.33:11434 0.0.0.0:*",
      "LISTEN 0 128 127.0.0.1:3199 0.0.0.0:*",
      "LISTEN 0 128 192.0.2.33:3199 0.0.0.0:*",
    ];
    for (const table of [lines, [...lines].reverse()]) {
      const rows = exposureRows(...table);
      assert.deepEqual(
        rows.map(({ status }) => status),
        ["warn", "warn"],
      );
      assert.deepEqual(
        rows.map(({ findingSources }) => findingSources?.length),
        [1, 1],
      );
    }
  });
});

describe("service exposure endpoints and unavailable tables", () => {
  it("classifies macOS and Windows local IPv4 and IPv6 endpoints", () => {
    const mac = exposureRows(
      "tcp4 0 0 127.0.0.1.11434 *.* LISTEN",
      "tcp6 0 0 fe80::1%en0.11434 *.* LISTEN",
      "tcp6 0 0 0:0:0:0:0:0:0:0.3199 *.* LISTEN",
    );
    assert.deepEqual(
      mac.map(({ status }) => status),
      ["warn", "warn"],
    );
    assert.match(mac[0].detail, /non-loopback address/);
    assert.match(mac[1].detail, /all interfaces/);

    const windows = exposureRows(
      "TCP [::ffff:7f00:1]:11434 [::]:0 LISTENING",
      "TCP [0:0:0:0:0:0:0:1]:3199 [::]:0 LISTENING",
      "TCP 127.12.1.0:3199 0.0.0.0:0 LISTENING",
    );
    for (const row of windows) {
      assert.equal(row.status, "pass");
      assert.equal(row.detail, "localhost only");
      assert.equal(row.findingSources, undefined);
    }
  });

  it("distinguishes unavailable tables and target ports without a verified local listener", () => {
    const rows = [ollamaRow("running", null), remoteApiRow(null)];
    assert.deepEqual(
      rows.map(({ evidenceStatus }) => evidenceStatus),
      ["unavailable", "unavailable"],
    );

    const missing = exposureRows(
      "truncated listener output",
      "LISTEN 0 10 127.0.0.1:12434 127.0.0.1:11434",
      "LISTEN 0 10 127.0.0.1:3000 127.0.0.1:3199",
      "LISTEN 0 10 999.0.0.1:3199 0.0.0.0:*",
    );
    assert.deepEqual(
      missing.map(({ evidenceStatus }) => evidenceStatus),
      ["missing", "missing"],
    );
    for (const row of [...rows, ...missing]) {
      assert.equal(row.status, "skip");
      assert.equal(row.hasFindings, undefined);
      assert.equal(row.findingSources, undefined);
    }
  });
});
