import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  runImportAdapters,
  type ImportAdapter,
  type ImportAdapterResult,
} from "./import-contract.js";

function adapterReturning(source: string, result: ImportAdapterResult): ImportAdapter {
  return {
    source,
    supportsToolCapture: false,
    read: () => result,
  };
}

describe("memory import contract (phase 3a)", () => {
  it("distinguishes empty ok, missing, unsupported, unreadable and corrupt outcomes", () => {
    const adapters: ImportAdapter[] = [
      adapterReturning("empty", {
        status: "ok",
        source: "empty",
        path: "/tmp/empty",
        sessions: [],
        toolCaptureSupported: false,
        corruptLines: 0,
      }),
      adapterReturning("missing", { status: "missing", source: "missing", path: "/tmp/none" }),
      adapterReturning("unsupported", {
        status: "unsupported",
        source: "unsupported",
        reason: "tool capture unavailable",
      }),
      adapterReturning("unreadable", {
        status: "unreadable",
        source: "unreadable",
        path: "/tmp/locked",
        reason: "EACCES",
      }),
      adapterReturning("corrupt", {
        status: "corrupt",
        source: "corrupt",
        path: "/tmp/bad",
        reason: "invalid jsonl",
        corruptLines: 3,
      }),
    ];

    const results = runImportAdapters(adapters);
    assert.deepEqual(
      results.map((r) => [r.source, r.status]),
      [
        ["empty", "ok"],
        ["missing", "missing"],
        ["unsupported", "unsupported"],
        ["unreadable", "unreadable"],
        ["corrupt", "corrupt"],
      ],
    );
  });

  it("isolates a throwing adapter so other adapters still report their results", () => {
    const throwing: ImportAdapter = {
      source: "boom",
      supportsToolCapture: false,
      read: () => {
        throw new Error("disk failure");
      },
    };
    const healthy = adapterReturning("ok-source", {
      status: "ok",
      source: "ok-source",
      path: "/tmp/ok",
      sessions: [],
      toolCaptureSupported: true,
      corruptLines: 0,
    });

    const results = runImportAdapters([throwing, healthy]);
    assert.equal(results[0]?.status, "unreadable");
    if (results[0]?.status === "unreadable") {
      assert.match(results[0].reason, /disk failure/);
    }
    assert.equal(results[1]?.status, "ok");
  });
});
