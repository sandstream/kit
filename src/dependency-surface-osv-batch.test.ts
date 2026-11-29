import assert from "node:assert/strict";
import { it } from "node:test";

import { queryDependencyAdvisoryBatch } from "./dependency-surface-osv-batch.js";

const packages = [
  { name: "@scope/first", version: "1.2.3" },
  { name: "second", version: "2.4.0" },
];

it("can continue two exact package versions with the same opaque token", async () => {
  const token = "shared+/=";
  const requests: unknown[] = [];
  const results = await queryDependencyAdvisoryBatch(packages, async (url, body) => {
    assert.equal(url, "https://api.osv.dev/v1/querybatch");
    requests.push(JSON.parse(body));
    return JSON.stringify({
      results:
        requests.length === 1
          ? [{ next_page_token: token }, { next_page_token: token }]
          : [{ vulns: [{ id: "GHSA-first" }] }, { vulns: [{ id: "GHSA-second" }] }],
    });
  });
  assert.deepEqual(requests, [
    {
      queries: [
        { package: { name: "@scope/first", ecosystem: "npm" }, version: "1.2.3" },
        { package: { name: "second", ecosystem: "npm" }, version: "2.4.0" },
      ],
    },
    {
      queries: [
        {
          package: { name: "@scope/first", ecosystem: "npm" },
          version: "1.2.3",
          page_token: token,
        },
        { package: { name: "second", ecosystem: "npm" }, version: "2.4.0", page_token: token },
      ],
    },
  ]);
  assert.deepEqual(results, [
    { ids: ["GHSA-first"], complete: true },
    { ids: ["GHSA-second"], complete: true },
  ]);
});

it("keeps results already bound to their package when a continuation fails", async () => {
  for (const continuation of [
    '{"results":[{"vulns":[{"id":"GHSA-unbound"}]},{}]}',
    '{"results":[{"vulns":[{"id":"GHSA-unbound"}],"vulns":[]}]}',
    new Error("HTTP 503 on continuation for @scope/first"),
  ]) {
    let requests = 0;
    const results = await queryDependencyAdvisoryBatch(packages, async () => {
      requests++;
      if (requests > 1) {
        if (continuation instanceof Error) throw continuation;
        return continuation;
      }
      return JSON.stringify({
        results: [
          { vulns: [{ id: "GHSA-first" }], next_page_token: "continue" },
          { vulns: [{ id: "GHSA-second" }] },
        ],
      });
    });
    assert.equal(requests, 2);
    assert.deepEqual(results[0]?.ids, ["GHSA-first"]);
    assert.equal(results[0]?.complete, false);
    assert.equal(results[0]?.gap?.status, "partial");
    const reason =
      continuation instanceof Error
        ? "OSV returned HTTP 503"
        : "OSV returned an invalid batch response";
    assert.equal(results[0]?.gap?.reason, reason);
    assert.deepEqual(results[1], { ids: ["GHSA-second"], complete: true });
  }
});
