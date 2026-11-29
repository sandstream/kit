import assert from "node:assert/strict";
import { it } from "node:test";
import { queryOsvRelease } from "./check-osv-release.js";

const target = { ecosystem: "Go", name: "github.com/aquasecurity/trivy", version: "v0.76.1" };

it("submits only the exact release and accepts a complete empty response", async () => {
  let requests = 0;
  const fetchPage: typeof fetch = async (input, init) => {
    requests++;
    assert.equal(String(input), "https://api.osv.dev/v1/query");
    assert.equal(init?.method, "POST");
    assert.equal(init?.redirect, "error");
    assert.equal(init?.credentials, "omit");
    assert.deepEqual([...new Headers(init?.headers)], [["content-type", "application/json"]]);
    assert.deepEqual(JSON.parse(String(init?.body)), {
      package: { ecosystem: "Go", name: "github.com/aquasecurity/trivy" },
      version: "v0.76.1",
    });
    return Response.json({});
  };

  assert.deepEqual(await queryOsvRelease(target, { fetch: fetchPage }), { ids: [] });
  assert.equal(requests, 1);
});

it("binds every page to the same release and deduplicates returned advisory IDs", async () => {
  const requests: unknown[] = [];
  const pages = [
    { next_page_token: "first+opaque/=" },
    { vulns: [{ id: "GO-2026-1001" }], next_page_token: "second_opaque-" },
    { vulns: [{ id: "GO-2026-1001" }, { id: "GHSA-abcd-1234-efgh" }] },
  ];
  const fetchPage: typeof fetch = async (_input, init) => {
    requests.push(JSON.parse(String(init?.body)));
    return Response.json(pages[requests.length - 1]);
  };

  assert.deepEqual(await queryOsvRelease(target, { fetch: fetchPage }), {
    ids: ["GO-2026-1001", "GHSA-abcd-1234-efgh"],
  });
  const query = {
    package: { ecosystem: "Go", name: "github.com/aquasecurity/trivy" },
    version: "v0.76.1",
  };
  assert.deepEqual(requests, [
    query,
    { ...query, page_token: "first+opaque/=" },
    { ...query, page_token: "second_opaque-" },
  ]);
});

it("accepts an explicit empty list and rejects bodies outside the OSV response format", async () => {
  const fetchEmpty: typeof fetch = async () => Response.json({ vulns: [] });
  assert.deepEqual(await queryOsvRelease(target, { fetch: fetchEmpty }), { ids: [] });

  for (const badBody of [null, [], { error: "unavailable" }, { vulns: {} }]) {
    const fetchPage: typeof fetch = async () => Response.json(badBody);
    const result = await queryOsvRelease(target, { fetch: fetchPage });
    assert.deepEqual(result.ids, []);
    assert.equal(result.gap?.status, "malformed");
  }
  const fetchHtml: typeof fetch = async () =>
    new Response("{}", { headers: { "Content-Type": "text/html" } });
  assert.equal((await queryOsvRelease(target, { fetch: fetchHtml })).gap?.status, "malformed");
});

it("keeps known IDs when a later page fails or a record is malformed", async () => {
  for (const [laterPage, additionalIds] of [
    [new Response(null, { status: 503 }), []],
    [new Response("broken JSON", { headers: { "Content-Type": "application/json" } }), []],
    [Response.json({ vulns: [{ id: "GO-2026-1002" }, null] }), ["GO-2026-1002"]],
  ] as const) {
    let requests = 0;
    const fetchPage: typeof fetch = async () => {
      requests++;
      return requests === 1
        ? Response.json({ vulns: [{ id: "GO-2026-1001" }], next_page_token: "continue" })
        : laterPage;
    };
    const result = await queryOsvRelease(target, { fetch: fetchPage });
    assert.deepEqual(result.ids, ["GO-2026-1001", ...additionalIds]);
    assert.equal(result.gap?.status, "partial");
    assert.equal(requests, 2);
  }
});

it("keeps bounded positive evidence when the release exceeds the advisory limit", async () => {
  const vulns = Array.from({ length: 1001 }, (_, index) => ({ id: "GO-2026-" + (2000 + index) }));
  const result = await queryOsvRelease(target, { fetch: async () => Response.json({ vulns }) });
  assert.equal(result.gap?.status, "partial");
  assert.equal(result.ids.length, 1000);
  assert.equal(result.ids[0], "GO-2026-2000");
  assert.equal(result.ids.at(-1), "GO-2026-2999");
});

it("refuses unsafe endpoints and unversioned requests", async () => {
  let requests = 0;
  const fetchPage: typeof fetch = async () => {
    requests++;
    return Response.json({});
  };
  for (const endpoint of [
    new URL("https://my-user:my-pass@osv.example/v1/query"),
    new URL("http://osv.example/v1/query"),
    new URL("https://osv.example/v1/query?secret=123"),
  ]) {
    const result = await queryOsvRelease(target, { fetch: fetchPage, endpoint });
    assert.equal(result.gap?.status, "unavailable");
  }
  const unversioned = await queryOsvRelease({ ...target, version: "" }, { fetch: fetchPage });
  assert.equal(unversioned.gap?.status, "unavailable");
  assert.equal(requests, 0);
});

it("rejects redirects and refuses repeated, oversized, and endless continuation tokens", async () => {
  const fetchRedirect: typeof fetch = async () =>
    Response.redirect("https://other.example/v1/query");
  assert.equal(
    (await queryOsvRelease(target, { fetch: fetchRedirect })).gap?.status,
    "unavailable",
  );

  for (const tokenOf of [
    () => "same",
    () => "x".repeat(10_000),
    (page: number) => `continue-${page}`,
  ]) {
    let requests = 0;
    const fetchPage: typeof fetch = async () => {
      requests++;
      return Response.json(requests < 30 ? { next_page_token: tokenOf(requests) } : {});
    };
    const result = await queryOsvRelease(target, { fetch: fetchPage });
    assert.ok(result.gap);
    assert.ok(requests < 30);
  }
});

it("bounds total response bytes and gives all pages the same deadline", async () => {
  let requests = 0;
  let deadline: AbortSignal | undefined;
  const fetchPage: typeof fetch = async (_input, init) => {
    requests++;
    if (requests === 1) {
      assert.ok(init?.signal);
      deadline = init.signal;
    } else {
      assert.equal(init?.signal, deadline);
    }
    const vuln = { id: `GO-2026-100${requests}`, details: "x".repeat(3 * 1024 * 1024) };
    return Response.json({
      vulns: [vuln],
      ...(requests === 1 ? { next_page_token: "continue" } : {}),
    });
  };

  const result = await queryOsvRelease(target, { fetch: fetchPage });
  assert.deepEqual(result.ids, ["GO-2026-1001"]);
  assert.equal(result.gap?.status, "partial");
  assert.equal(requests, 2);
});
