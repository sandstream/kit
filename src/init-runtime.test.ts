import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { initLockEntries, initRuntimeVerdict } from "./init-runtime.js";
import type { RuntimeSpec } from "./upstream-runtimes.js";
import type { UpstreamLookup } from "./upstream-sources.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NOW = Date.parse("2026-12-05T12:00:00Z");

const rel = (tag: string, body: string) => ({
  tag,
  version: null,
  name: tag,
  body,
  url: "https://r",
  prerelease: false,
  publishedAt: "d",
});

const SCHEDULE = JSON.stringify({ v20: { end: "2026-04-30" }, v22: { end: "2027-04-30" } });

function lookup(releases: ReturnType<typeof rel>[], schedule = SCHEDULE): UpstreamLookup {
  return {
    status: "ok",
    npm: [],
    github: [{ name: "nodejs/node", ok: true, releases }],
    tags: [],
    files: [{ name: "nodejs/Release:schedule.json", ok: true, text: schedule }],
  };
}

const NOTHING_CACHED: UpstreamLookup = {
  status: "unknown",
  npm: [],
  github: [
    {
      name: "nodejs/node",
      ok: false,
      error: "not in the cache or older than its limit (run kit upstream check)",
    },
  ],
  tags: [],
  files: [{ name: "nodejs/Release:schedule.json", ok: false, error: "not in the cache" }],
};

function nodeProject(): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-init-runtime-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ engines: { node: "26" } }));
  // A Python project file too: init asks about Node only, and runs no other interpreter.
  writeFileSync(join(dir, ".python-version"), "3.12\n");
  return dir;
}

async function verdictFor(installed: string, found: UpstreamLookup) {
  const dir = nodeProject();
  const seen: string[] = [];
  try {
    const verdict = await initRuntimeVerdict(dir, {
      readInstalled: async (spec: RuntimeSpec) => {
        seen.push(spec.id);
        return installed;
      },
      lookup: async (_service, opts) => {
        assert.equal(opts.cacheOnly, true, "kit init reads the cache only; it opens no socket");
        return found;
      },
      now: () => NOW,
    });
    return { verdict, seen };
  } finally {
    rmTemp(dir);
  }
}

describe("kit init: a Node pin mismatch is a warning", () => {
  it("returns the mismatches instead of throwing, and writes no lock entries", async () => {
    const out = await initLockEntries({ node: "26" }, async () => {
      throw Object.assign(new Error("node: installed 22.23.5 does not satisfy 26"), {
        name: "LockMismatchError",
        mismatches: [{ name: "node", installed: "22.23.5", required: "26" }],
      });
    });
    assert.equal(out.entries, null);
    assert.deepEqual(out.warnings, ["node: installed 22.23.5 does not satisfy 26"]);
  });

  it("passes entries through when every pin is satisfied", async () => {
    const entries = { node: { version: "22.23.5", source: "manual" as const } };
    const out = await initLockEntries({ node: "22" }, async () => entries);
    assert.deepEqual(out, { entries, warnings: [] });
  });

  it("still throws an error that is not a pin mismatch", async () => {
    await assert.rejects(
      initLockEntries({ node: "22" }, async () => {
        throw new Error("disk full");
      }),
      /disk full/,
    );
  });
});

describe("kit init: stops only when the installed Node is a security problem", () => {
  it("stops on an end-of-life major, with kit check's failing runtime: node row", async () => {
    const { verdict } = await verdictFor("20.19.0", lookup([]));
    assert.equal(verdict.stop?.name, "runtime: node");
    assert.equal(verdict.stop?.status, "fail");
    assert.match(verdict.stop?.detail ?? "", /end of life on 2026-04-30/);
  });

  it("stops when a newer patch of the installed line is a security release", async () => {
    const { verdict } = await verdictFor(
      "22.23.4",
      lookup([rel("v22.23.5", "This is a security release.\n* (CVE-2026-12345) http")]),
    );
    assert.equal(verdict.stop?.status, "fail");
    assert.match(verdict.stop?.detail ?? "", /security release/);
  });

  it("continues on a plain patch, with the warning row", async () => {
    const { verdict } = await verdictFor("22.23.4", lookup([rel("v22.23.5", "Bug fixes")]));
    assert.equal(verdict.stop, null);
    assert.equal(verdict.note?.status, "warn");
  });

  it("continues on a current release with no note", async () => {
    const { verdict } = await verdictFor("22.23.5", lookup([rel("v22.23.5", "Bug fixes")]));
    assert.deepEqual(verdict, { stop: null, note: null });
  });

  it("continues, and says so, when the release data is not cached", async () => {
    const { verdict } = await verdictFor("22.23.5", NOTHING_CACHED);
    assert.equal(verdict.stop, null);
    assert.match(verdict.note?.detail ?? "", /unverified/);
  });

  it("stops on an end-of-life major with nothing cached, from the pinned schedule", async () => {
    const { verdict } = await verdictFor("20.19.0", NOTHING_CACHED);
    assert.equal(verdict.stop?.name, "runtime: node");
    assert.equal(verdict.stop?.status, "fail");
    assert.match(verdict.stop?.detail ?? "", /end of life on 2026-04-30/);
  });

  it("reads only the Node runtime", async () => {
    const { seen } = await verdictFor("22.23.5", NOTHING_CACHED);
    assert.deepEqual(seen, ["node"]);
  });
});
