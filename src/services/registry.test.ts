/**
 * The services registry under concurrent writers, and the lease arithmetic.
 *
 * The concurrency test spawns real processes against one file: the failure it guards against is
 * two agents registering at the same moment and one entry silently vanishing (read, read, write,
 * write). An in-process loop cannot interleave like that.
 *
 * The paused-holder test is the reproduction from kit-research
 * `implicit-state-machines-tla-dst-vs-kit` (E1): a holder that looks paused for 60 s while it holds
 * the lock, and two more writers. With the old lock broken by age, 1 or 2 of the 3 entries survived.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { rmTemp } from "../temp-cleanup.test-support.js";
import {
  leaseActive,
  mutateRegistry,
  parseTtl,
  readRegistry,
  validateRef,
  type ServiceEntry,
} from "./registry.js";

const REGISTRY_MODULE = pathToFileURL(
  join(dirname(fileURLToPath(import.meta.url)), "registry.js"),
).href;

function entry(name: string, leaseUntil: string): ServiceEntry {
  return {
    name,
    kind: "container",
    ref: name,
    project: "/p",
    owner: { agent: "claude", session: "s1" },
    startedAt: new Date(0).toISOString(),
    leaseUntil,
  };
}

function runWriter(file: string, name: string): Promise<number> {
  return runChild(
    file,
    `
    await mutateRegistry((reg) => {
      reg.services.push({ name: ${JSON.stringify(name)}, kind: "container", ref: "r", project: "/p",
        owner: { agent: "unknown" }, startedAt: "x", leaseUntil: "x" });
      return { result: undefined };
    }, ${JSON.stringify(file)});
  `,
  );
}

describe("services registry file", () => {
  it("keeps every entry when many processes write at the same time", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-services-reg-"));
    try {
      const file = join(dir, "services.json");
      const names = Array.from({ length: 12 }, (_, i) => `w${i}`);
      const codes = await Promise.all(names.map((n) => runWriter(file, n)));
      assert.deepEqual(
        codes,
        names.map(() => 0),
      );
      const got = readRegistry(file)
        .services.map((e) => e.name)
        .sort();
      assert.deepEqual(got, [...names].sort());
      // No temp file is left behind. The SQLite lock file stays: it is never unlinked.
      assert.deepEqual(readdirSync(dir).sort(), ["services.json", "services.json.lock.sqlite"]);
    } finally {
      rmTemp(dir);
    }
  });

  it("does not write when the change says write: false", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-services-reg-"));
    try {
      const file = join(dir, "services.json");
      await mutateRegistry(() => ({ result: undefined, write: false }), file);
      assert.deepEqual(readdirSync(dir), ["services.json.lock.sqlite"]);
    } finally {
      rmTemp(dir);
    }
  });

  it("refuses a corrupt file instead of treating it as empty", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-services-reg-"));
    try {
      const file = join(dir, "services.json");
      writeFileSync(file, "{not json");
      assert.throws(() => readRegistry(file), /not valid JSON/);
      await assert.rejects(
        async () => mutateRegistry(() => ({ result: 1 }), file),
        /not valid JSON/,
      );
    } finally {
      rmTemp(dir);
    }
  });

  it("is not blocked by a writer that exited while it held the lock", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-services-reg-"));
    try {
      const file = join(dir, "services.json");
      // The child leaves without releasing anything: no finally block, no close.
      const code = await runChild(
        file,
        `
        await mutateRegistry(() => { process.exit(0); }, ${JSON.stringify(file)});
      `,
      );
      assert.equal(code, 0);
      const started = Date.now();
      await mutateRegistry((reg) => {
        reg.services.push(entry("a", new Date().toISOString()));
        return { result: undefined };
      }, file);
      assert.equal(readRegistry(file).services.length, 1);
      assert.ok(Date.now() - started < 4000, "the next writer waited for a dead holder");
    } finally {
      rmTemp(dir);
    }
  });
});

/** How long a writer in the paused-holder test holds the lock while it waits for the next one. */
const HOLD_MS = 1500;

function runChild(file: string, body: string): Promise<number> {
  const script = `
    const { mutateRegistry } = await import(${JSON.stringify(REGISTRY_MODULE)});
    ${body}
  `;
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
      stdio: "inherit",
    });
    child.on("exit", (code) => resolve(code ?? 1));
  });
}

/**
 * One writer. Inside the lock it records when it entered and left. With `paused` it backdates the
 * old lock file by 60 s, which is what a holder paused for 60 s looks like to a lock broken by
 * age. With `waitFor` it holds the lock until that writer has entered, or for HOLD_MS.
 */
function pausedWriter(file: string, name: string, opts: { paused?: boolean; waitFor?: string }) {
  const dir = dirname(file);
  return runChild(
    file,
    `
    const fs = await import("node:fs");
    const { join } = await import("node:path");
    const dir = ${JSON.stringify(dir)};
    const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
    await mutateRegistry((reg) => {
      fs.writeFileSync(join(dir, ${JSON.stringify(`${name}.in`)}), String(Date.now()));
      if (${opts.paused === true}) {
        const old = new Date(Date.now() - 60_000);
        try { fs.utimesSync(${JSON.stringify(`${file}.lock`)}, old, old); } catch {}
      }
      const until = Date.now() + ${HOLD_MS};
      const other = ${JSON.stringify(opts.waitFor ? join(dir, `${opts.waitFor}.in`) : "")};
      while (other && !fs.existsSync(other) && Date.now() < until) sleep(10);
      reg.services.push({ name: ${JSON.stringify(name)}, kind: "container", ref: "r", project: "/p",
        owner: { agent: "unknown" }, startedAt: "x", leaseUntil: "x" });
      fs.writeFileSync(join(dir, ${JSON.stringify(`${name}.out`)}), String(Date.now()));
      return { result: undefined };
    }, ${JSON.stringify(file)});
  `,
  );
}

async function marker(dir: string, name: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (!existsSync(join(dir, name))) {
    if (Date.now() > deadline) return false;
    await delay(10);
  }
  return true;
}

function interval(dir: string, name: string): [number, number] {
  const read = (suffix: string) => Number(readFileSync(join(dir, `${name}${suffix}`), "utf8"));
  return [read(".in"), read(".out")];
}

describe("services registry lock with a paused holder (E1)", () => {
  it(
    "keeps all three entries and never lets two writers in at once",
    { timeout: 60_000 },
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "kit-services-pause-"));
      try {
        const file = join(dir, "services.json");
        // H takes the lock and "pauses" until W1 is in (a lock broken by age lets W1 in) or HOLD_MS.
        const h = pausedWriter(file, "H", { paused: true, waitFor: "W1" });
        assert.ok(await marker(dir, "H.in", 20_000), "H never took the lock");
        // W1 arrives while H holds the lock, and holds it until W2 is in, or HOLD_MS.
        const w1 = pausedWriter(file, "W1", { waitFor: "W2" });
        assert.ok(await marker(dir, "W1.in", 20_000), "W1 never took the lock");
        // W2 arrives while W1 holds the lock.
        const w2 = pausedWriter(file, "W2", {});
        assert.deepEqual(await Promise.all([h, w1, w2]), [0, 0, 0]);
        const names = readRegistry(file).services.map((e) => e.name);
        assert.deepEqual([...names].sort(), ["H", "W1", "W2"], `registry holds ${names.join(",")}`);
        const spans = ["H", "W1", "W2"].map((n) => interval(dir, n)).sort((x, y) => x[0] - y[0]);
        for (let i = 1; i < spans.length; i++) {
          assert.ok(spans[i]![0] >= spans[i - 1]![1], "two writers held the lock at once");
        }
      } finally {
        rmTemp(dir);
      }
    },
  );
});

describe("services registry values", () => {
  it("computes the lease from leaseUntil", () => {
    const now = Date.parse("2026-11-01T12:00:00Z");
    assert.equal(leaseActive(entry("a", "2026-11-01T12:00:01Z"), now), true);
    assert.equal(leaseActive(entry("a", "2026-11-01T12:00:00Z"), now), false);
    assert.equal(leaseActive(entry("a", "garbage"), now), false);
  });

  it("parses TTLs and rejects nonsense", () => {
    assert.equal(parseTtl(undefined), 4 * 3_600_000);
    assert.equal(parseTtl("30m"), 30 * 60_000);
    assert.equal(parseTtl("2d"), 2 * 86_400_000);
    assert.equal(parseTtl("0h"), null);
    assert.equal(parseTtl("31d"), null);
    assert.equal(parseTtl("4 hours"), null);
  });

  it("validates refs before they reach a command line", () => {
    assert.equal(validateRef("pid", "123"), null);
    assert.notEqual(validateRef("pid", "0"), null);
    assert.equal(validateRef("port", "54321"), null);
    assert.notEqual(validateRef("port", "70000"), null);
    assert.equal(validateRef("supabase", "my-project_1"), null);
    assert.notEqual(validateRef("supabase", "x; rm -rf /"), null);
    assert.notEqual(validateRef("container", "-rf"), null);
  });
});
