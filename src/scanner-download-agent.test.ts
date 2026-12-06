/**
 * A scanner download is opt-in inside an agent session (kit-research
 * `human-needs-genie-needs-vs-kit`, A7): the first `kit review` in a session downloaded and ran
 * bumblebee v0.1.2 (6.7 MB) unless `KIT_NO_DOWNLOAD=1` was set. bumblebee is the only scanner kit
 * downloads on demand (`bumblebee.ts`).
 *
 * The CLI runs with `globalThis.fetch` replaced by a stub (`--import`), which records each URL and
 * answers 404, so no test here downloads anything, on main or on this branch.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { bumblebeeDownloadOptions } from "./check-security.js";
import { CLI_PATH, outsideAgentSession } from "./cli-run.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const STUB = `import { appendFileSync } from "node:fs";
globalThis.fetch = async (url) => {
  appendFileSync(process.env.KIT_TEST_FETCH_LOG, String(url) + "\\n");
  return new Response("", { status: 404, statusText: "stubbed" });
};
`;

let dir = "";
let stub = "";
before(() => {
  dir = mkdtempSync(join(tmpdir(), "kit-agent-no-download-"));
  writeFileSync(join(dir, ".kit.toml"), '[project]\nname = "fx"\n');
  stub = join(mkdtempSync(join(tmpdir(), "kit-fetch-stub-")), "stub.mjs");
  writeFileSync(stub, STUB);
});
after(() => {
  rmTemp(dir);
  rmTemp(join(stub, ".."));
});

interface Row {
  name: string;
  status: string;
  detail: string;
  didNotRun?: boolean;
  suggestion?: string;
}

/** `kit check --category security --json` with `extra` env; the bumblebee row and the URLs fetched. */
function check(extra: NodeJS.ProcessEnv): { row: Row; fetched: string[] } {
  const env = outsideAgentSession();
  for (const key of ["KIT_NO_DOWNLOAD", "KIT_ALLOW_DOWNLOAD", "KIT_AIRGAP", "KIT_BUMBLEBEE"]) {
    delete env[key];
  }
  delete env.KIT_BUMBLEBEE_BIN;
  const cache = mkdtempSync(join(tmpdir(), "kit-bumblebee-cache-"));
  const log = join(cache, "fetched.log");
  try {
    const r = spawnSync(
      process.execPath,
      ["--import", pathToFileURL(stub).href, CLI_PATH, "check", "--category", "security", "--json"],
      {
        cwd: dir,
        encoding: "utf-8",
        env: { ...env, KIT_BUMBLEBEE_CACHE: cache, KIT_TEST_FETCH_LOG: log, ...extra },
        timeout: 120_000,
      },
    );
    // Compact the report, so a row is one `{…}` with no nested object between its braces.
    const compact = JSON.stringify(JSON.parse(r.stdout));
    const rows = compact.match(/\{[^{}]*"name":"bumblebee \(supply-chain\)"[^{}]*\}/);
    assert.ok(rows, `no bumblebee row in:\n${r.stdout}\n${r.stderr}`);
    const fetched = existsSync(log) ? readFileSync(log, "utf-8").split("\n").filter(Boolean) : [];
    return { row: JSON.parse(rows[0]) as Row, fetched };
  } finally {
    rmTemp(cache);
  }
}

const bumblebeeUrls = (urls: string[]) => urls.filter((u) => u.includes("perplexityai/bumblebee"));

describe("scanner download: the decision", () => {
  it("is skipped in a Claude Code or Codex session, naming the session", () => {
    assert.deepEqual(bumblebeeDownloadOptions({ CLAUDECODE: "1" }), {
      allowDownload: false,
      skippedIn: "Claude Code",
    });
    assert.deepEqual(bumblebeeDownloadOptions({ CODEX_THREAD_ID: "t" }), {
      allowDownload: false,
      skippedIn: "Codex",
    });
  });

  it("is allowed outside a detected session, and with KIT_ALLOW_DOWNLOAD=1 inside one", () => {
    assert.deepEqual(bumblebeeDownloadOptions({}), { allowDownload: true });
    assert.deepEqual(bumblebeeDownloadOptions({ CLAUDECODE: "1", KIT_ALLOW_DOWNLOAD: "1" }), {
      allowDownload: true,
    });
    // Not detected (agent-session.ts): Cursor's and Gemini CLI's sessions keep the download.
    assert.deepEqual(bumblebeeDownloadOptions({ CURSOR_TRACE_ID: "x", GEMINI_CLI: "1" }), {
      allowDownload: true,
    });
  });

  it("KIT_NO_DOWNLOAD=1 refuses everywhere, over KIT_ALLOW_DOWNLOAD", () => {
    for (const env of [
      { KIT_NO_DOWNLOAD: "1" },
      { KIT_NO_DOWNLOAD: "1", CLAUDECODE: "1", KIT_ALLOW_DOWNLOAD: "1" },
    ]) {
      assert.deepEqual(bumblebeeDownloadOptions(env), { allowDownload: false });
    }
  });
});

describe("scanner download: kit check (compiled CLI, stubbed downloader)", () => {
  for (const [session, env] of [
    ["Claude Code", { CLAUDECODE: "1" }],
    ["Codex", { CODEX_THREAD_ID: "thread-1" }],
  ] as const) {
    it(`${session} session: no download is attempted and the row is a gap, not a pass`, () => {
      const { row, fetched } = check(env);
      assert.deepEqual(bumblebeeUrls(fetched), []);
      assert.notEqual(row.status, "pass");
      assert.equal(row.didNotRun, true);
      assert.match(
        row.detail,
        new RegExp(`not installed — download skipped in a ${session} session`),
      );
      assert.match(row.suggestion ?? "", /KIT_ALLOW_DOWNLOAD=1/);
      assert.match(row.suggestion ?? "", /kit check --category security/);
    });
  }

  // bumblebee ships no Windows binary, so there an uncached scanner is `unsupported` before any
  // download, inside a session or not; the skip above still holds there.
  const noRelease = process.platform === "win32" ? "bumblebee has no Windows release" : false;

  it("outside an agent session: the download is attempted, as before", { skip: noRelease }, () => {
    const { row, fetched } = check({});
    assert.equal(bumblebeeUrls(fetched).length, 1, fetched.join("\n"));
    assert.match(row.detail, /download failed: HTTP 404/);
  });

  it(
    "KIT_ALLOW_DOWNLOAD=1 inside a session: the download is attempted",
    { skip: noRelease },
    () => {
      const { fetched } = check({ CLAUDECODE: "1", KIT_ALLOW_DOWNLOAD: "1" });
      assert.equal(bumblebeeUrls(fetched).length, 1, fetched.join("\n"));
    },
  );

  it("KIT_NO_DOWNLOAD=1 inside a session still refuses, as it says", () => {
    const { row, fetched } = check({
      CLAUDECODE: "1",
      KIT_NO_DOWNLOAD: "1",
      KIT_ALLOW_DOWNLOAD: "1",
    });
    assert.deepEqual(bumblebeeUrls(fetched), []);
    assert.match(row.detail, /downloads are disabled \(KIT_NO_DOWNLOAD\)/);
  });
});
