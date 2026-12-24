/** B326: a job that runs outside text or code and can write a build cache trusted jobs read. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { auditWorkflow } from "./gha-audit.js";

const HEAD =
  "      - uses: actions/checkout@v7\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
const wf = (on: string, steps: string, job = "", top = "") =>
  `on: ${on}\n${top}jobs:\n  build:\n    runs-on: x\n${job}    steps:\n${steps}`;
const run = (cmd: string) => `      - run: ${cmd}\n`;
const rows = (text: string) =>
  auditWorkflow(text, "wf.yml")
    .filter((r) => /remote cache|cache-mode/.test(r.name))
    .map((r) => [r.name.replace(" (wf.yml)", ""), r.severity, r.detail.split(": ")[0]]);

const TURBO = "    env:\n      TURBO_TOKEN: ${{ secrets.T }}\n";
const BAZEL = run("bazel build --remote_cache=grpc://cache.example //...");
const named = (tool: string) => `untrusted job can write the ${tool} remote cache: job build`;

describe("gha-audit: a shared build cache an untrusted job can write", () => {
  it("flags a remote cache where pull-request code or an agent runs on an outsider trigger", () => {
    const turbo = wf("pull_request_target", HEAD + run("npx turbo build"), TURBO);
    assert.deepEqual(rows(turbo), [[named("Turborepo"), "medium", "wf.yml:6"]]);
    const top = "env:\n  SCCACHE_BUCKET: b\n";
    const agent = wf("issues", run("claude -p 'triage'"), "", top);
    assert.deepEqual(rows(agent), [[named("sccache"), "medium", "wf.yml:3"]]);
  });

  it("flags cache-mode: write there, and not GitHub's own read-only default", () => {
    const cache = "      - uses: actions/cache@v5\n        with:\n          path: x\n";
    assert.deepEqual(rows(wf("pull_request_target", HEAD + cache)), []);
    const write = wf("workflow_run", cache, "", "cache-mode: write\n");
    assert.deepEqual(rows(write), [
      ["cache-mode: write on a trigger an outsider can start", "medium", "wf.yml:2"],
    ]);
    assert.deepEqual(rows(wf("push", cache, "", "cache-mode: write\n")), []);
  });

  it("on pull_request flags only a Bazel cache that a fork's run can write", () => {
    assert.deepEqual(rows(wf("pull_request", BAZEL)), [[named("Bazel"), "low", "wf.yml:6"]]);
    const readOnly = BAZEL.replace("//...", "--noremote_upload_local_results //...");
    const withKey = run("bazel build --remote_cache=x --remote_header=k=${{ secrets.K }} //...");
    for (const steps of [readOnly, withKey]) assert.deepEqual(rows(wf("pull_request", steps)), []);
    assert.deepEqual(rows(wf("pull_request", run("npx turbo build"), TURBO)), []);
  });

  it("does not flag a read-only cache, a job without outside input, or a push run", () => {
    const readOnly = `${TURBO}      TURBO_REMOTE_CACHE_READ_ONLY: true\n`;
    assert.deepEqual(rows(wf("pull_request_target", HEAD + run("turbo build"), readOnly)), []);
    assert.deepEqual(rows(wf("pull_request_target", run("turbo build"), TURBO)), []);
    assert.deepEqual(rows(wf("push", HEAD + BAZEL, TURBO)), []);
  });
});
