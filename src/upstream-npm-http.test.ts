import assert from "node:assert/strict";
import { it } from "node:test";
import { inspect } from "node:util";
import { createNpmLatestFetcher } from "./upstream-sources.js";

const payload = JSON.stringify({ "dist-tags": { latest: "1.46.0" } });
const data = new TextEncoder().encode(payload);
const bodyMarker = "inertFixtureRaw";
const maxBodyBytes = 16 * 1024 * 1024;

function readLatest(response: Response): Promise<string> {
  return createNpmLatestFetcher({
    registry: "https://registry.example",
    fetchFn: async () => response,
  })("fixture-package");
}

async function rejectsSafely(response: Response, reason: RegExp): Promise<void> {
  await assert.rejects(readLatest(response), (error: unknown) => {
    assert.ok(error instanceof Error);
    assert.match(error.message, reason);
    assert.doesNotMatch(inspect(error), new RegExp(bodyMarker));
    return true;
  });
}

function observableBody(bytes: Uint8Array) {
  let canceled = false;
  let pulled = false;
  const body = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        pulled = true;
        controller.enqueue(bytes);
        controller.close();
      },
      cancel() {
        canceled = true;
      },
    },
    { highWaterMark: 0 },
  );
  return { body, canceled: () => canceled, pulled: () => pulled };
}

it("rejects a complete JSON document returned with 206 and cancels its body", async () => {
  const source = observableBody(data);
  const range = "bytes 0-" + (data.length - 1) + "/" + (data.length + 12);
  const response = new Response(source.body, {
    status: 206,
    headers: { "content-range": range },
  });
  await rejectsSafely(response, /206|partial|content-range/i);
  assert.equal(source.canceled(), true);
  assert.equal(source.pulled(), false);
});

it("rejects Content-Range on a registry response that reports HTTP 200", async () => {
  const source = observableBody(data);
  const range = "bytes 0-" + (data.length - 1) + "/" + (data.length + 12);
  const response = new Response(source.body, { headers: { "content-range": range } });
  await rejectsSafely(response, /partial|content-range/i);
  assert.equal(source.canceled(), true);
});

it("requires the registry URL to answer directly without a followed redirect", async () => {
  const source = observableBody(data);
  const response = new Response(source.body);
  Object.defineProperty(response, "redirected", { value: true });
  let redirect: RequestRedirect | undefined;
  const fetcher = createNpmLatestFetcher({
    registry: "https://registry.example",
    fetchFn: async (_url, init) => {
      redirect = init?.redirect;
      return response;
    },
  });
  await assert.rejects(fetcher("fixture-package"), /redirect/i);
  assert.equal(redirect, "error");
  assert.equal(source.canceled(), true);
});

it("accepts a complete identity response with the correct declared length", async () => {
  const response = new Response(payload, {
    headers: { "content-encoding": "identity", "content-length": String(data.length) },
  });
  assert.equal(await readLatest(response), "1.46.0");
});

it("accepts a decoded gzip response without comparing its bytes to the wire length", async () => {
  const response = new Response(payload, {
    headers: { "content-encoding": "gzip", "content-length": String(data.length + 13) },
  });
  assert.equal(await readLatest(response), "1.46.0");
});

it("rejects a short identity body even when received bytes already form valid JSON", async () => {
  const response = new Response(payload, {
    headers: { "content-encoding": "identity", "content-length": String(data.length + 1) },
  });
  await rejectsSafely(response, /length|partial|incomplete|truncat/i);
});

it("rejects a stream error after valid JSON without echoing the error's raw data", async () => {
  let sent = false;
  const body = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        if (sent) controller.error(new Error(bodyMarker));
        else controller.enqueue(data);
        sent = true;
      },
    },
    { highWaterMark: 0 },
  );
  await rejectsSafely(new Response(body), /body|read|stream|complete/i);
});

it("rejects malformed JSON without echoing raw data", async () => {
  await rejectsSafely(new Response(bodyMarker + " is not JSON"), /malformed|invalid|JSON/i);
});

it("rejects duplicate latest tags even when either value is a usable version", async () => {
  const duplicate = '{"dist-tags":{"latest":"1.0.0","latest":"2.0.0"}}';
  await rejectsSafely(new Response(duplicate), /duplicate|malformed|invalid|JSON/i);
});

it("cancels a response whose declared identity length exceeds the registry body budget", async () => {
  const source = observableBody(data);
  const response = new Response(source.body, {
    headers: { "content-length": String(maxBodyBytes + 1) },
  });
  await rejectsSafely(response, /too large|limit|exceed|budget/i);
  assert.equal(source.canceled(), true);
  assert.equal(source.pulled(), false);
});

it("caps chunked registry data without a length header and cancels the excess body", async () => {
  const padding = new Uint8Array(1024 * 1024).fill(0x20);
  const paddingChunks = maxBodyBytes / padding.byteLength + 1;
  let delivered = 0;
  let canceled = false;
  const body = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        if (delivered === 0) controller.enqueue(data);
        else if (delivered <= paddingChunks) controller.enqueue(padding);
        else controller.close();
        delivered++;
      },
      cancel() {
        canceled = true;
      },
    },
    { highWaterMark: 0 },
  );
  await rejectsSafely(new Response(body), /too large|limit|exceed|budget/i);
  assert.equal(canceled, true);
});
