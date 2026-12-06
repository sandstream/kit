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
