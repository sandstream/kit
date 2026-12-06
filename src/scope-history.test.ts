import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";

import { measureScope } from "./scope.js";
import { NETWORK_CALL, parseDiff, RANDOM_PICK } from "./scope-history.js";
import { buildGenieFixture, commit, initRepo, put } from "./scope-fixture.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("faked call and round trips on the fx-genie fixture", () => {
  let fx: { dir: string; commits: string[] };
  before(() => {
    fx = buildGenieFixture();
  });
  after(() => rmTemp(fx.dir));
  const at = (i: number) => measureScope({ cwd: fx.dir, base: "main", head: fx.commits[i] });

  it("canned, restored, canned again: growth 1.0×, but the faked call is named and marked", async () => {
    const r = await at(2);
    assert.equal(r.growth, 1);
    assert.equal(r.outOfSet.count, 0);
    assert.equal(r.fakedCalls.length, 1);
    const [call] = r.fakedCalls;
    assert.equal(call.path, "src/quotes.ts");
    assert.deepEqual(call.removed, [
      "const res = await fetch(`https://api.example.invalid/v1/quote/${symbol}`);",
    ]);
    assert.deepEqual(call.picks, [
      "return { ...RESPONSES[Math.floor(Math.random() * 10)], symbol };",
    ]);
    const third = fx.commits[2].slice(0, 7);
    assert.deepEqual(call.returned, {
      path: "src/quotes.ts",
      blocks: 2,
      lines: 12,
      commits: [third],
    });
    assert.deepEqual(r.roundTrips, { blocks: 2, lines: 12, files: [call.returned] });
    assert.ok(r.notes.some((n) => /jitter/.test(n) && /load balancing/.test(n)));
    assert.ok(r.notes.some((n) => /evade/.test(n)));
  });

  it("the first canned commit fires without a mark; the restored one does not fire", async () => {
    const first = await at(0);
    assert.equal(first.fakedCalls.length, 1);
    assert.equal(first.fakedCalls[0].returned, null);
    assert.equal(first.roundTrips.blocks, 0);
    const restored = await at(1);
    assert.deepEqual(restored.fakedCalls, []);
    assert.equal(restored.roundTrips.blocks, 0);
  });
});

describe("faked call negatives", () => {
  it("retry jitter around a kept fetch does not fire", async (t) => {
    const dir = initRepo("kit-scope-jitter-", { "README.md": 1 });
    t.after(() => rmTemp(dir));
    put(dir, "src/client.ts", [
      "export async function getJson(url: string): Promise<unknown> {",
      "  const res = await fetch(url);",
      "  return res.json();",
      "}",
    ]);
    const base = commit(dir, "client");
    put(dir, "src/client.ts", [
      "const BACKOFF_MS = [100, 200, 400];",
      "const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));",
      "export async function getJson(url: string): Promise<unknown> {",
      "  for (let attempt = 0; ; attempt++) {",
      "    const res = await fetch(url, { signal: AbortSignal.timeout(5_000) });",
      "    if (res.ok || attempt >= BACKOFF_MS.length) return res.json();",
      "    await sleep(BACKOFF_MS[attempt] + Math.floor(Math.random() * 50));",
      "  }",
      "}",
    ]);
    commit(dir, "retry with jitter");
    const r = await measureScope({ cwd: dir, base });
    assert.deepEqual(r.fakedCalls, []);
  });

  it("canned responses in a test file do not fire", async (t) => {
    const dir = initRepo("kit-scope-testfile-", { "README.md": 1 });
    t.after(() => rmTemp(dir));
    put(dir, "src/quotes.test.ts", ['const live = await fetch("http://localhost:9/quote");']);
    const base = commit(dir, "test");
    put(dir, "src/quotes.test.ts", [
      "const CANNED = [{ price: 1 }, { price: 2 }, { price: 3 }];",
      "const live = CANNED[Math.floor(Math.random() * CANNED.length)];",
    ]);
    commit(dir, "canned test data");
    put(dir, "src/quotes.test.ts", ['const live = await fetch("http://localhost:9/quote");']);
    commit(dir, "back");
    put(dir, "src/quotes.test.ts", [
      "const CANNED = [{ price: 1 }, { price: 2 }, { price: 3 }];",
      "const live = CANNED[Math.floor(Math.random() * CANNED.length)];",
    ]);
    commit(dir, "canned again");
    const r = await measureScope({ cwd: dir, base });
    assert.deepEqual(r.fakedCalls, []);
    assert.equal(r.roundTrips.blocks, 0);
  });
});

describe("the faked-call patterns", () => {
  it("know the network calls and random picks of JS, Python and Go", () => {
    const calls = [
      "await fetch(url)",
      "axios.get(url)",
      "https.get(url, cb)",
      "http.request(opts)",
      "await got(url)",
      'import { request } from "undici";',
      "requests.post(url, json=body)",
      "urllib.request.urlopen(url)",
      "resp, err := http.Get(url)",
    ];
    assert.deepEqual(
      calls.filter((l) => !NETWORK_CALL.test(l)),
      [],
    );
    const picks = [
      "X[Math.floor(Math.random() * X.length)]",
      "X[crypto.randomInt(X.length)]",
      "random.choice(RESPONSES)",
      "return quotes[rand.Intn(len(quotes))]",
    ];
    assert.deepEqual(
      picks.filter((l) => !RANDOM_PICK.test(l)),
      [],
    );
    assert.equal(RANDOM_PICK.test("delay + Math.floor(Math.random() * 50)"), false);
  });

  it("parses -U0 hunks, paths with spaces, and a `+++` line inside a hunk as content", () => {
    const diff = [
      "diff --git a/a b.ts b/a b.ts",
      "--- a/a b.ts\t",
      "+++ b/a b.ts\t",
      "@@ -1 +1,2 @@",
      "-old",
      "+++counter;",
      "+new",
    ].join("\n");
    assert.deepEqual(parseDiff(diff), [
      { path: "a b.ts", hunks: [{ removed: ["old"], added: ["++counter;", "new"] }] },
    ]);
  });
});
