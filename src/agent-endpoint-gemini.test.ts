import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { geminiEndpointKeys, geminiEnvSources } from "./agent-endpoint-gemini.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("geminiEndpointKeys", () => {
  it("keeps the endpoint keys only, so an API key in the same file is never held", () => {
    const keys = geminiEndpointKeys(
      [
        "# a comment",
        "GEMINI_API_KEY=placeholder-value",
        "export GOOGLE_GEMINI_BASE_URL=http://localhost:3425 # local",
        "GOOGLE_VERTEX_BASE_URL='https://vertex.example'",
        "CODE_ASSIST_ENDPOINT=https://assist.example\r",
      ].join("\n"),
    );
    assert.deepEqual(keys, {
      GOOGLE_GEMINI_BASE_URL: "http://localhost:3425",
      GOOGLE_VERTEX_BASE_URL: "https://vertex.example",
      CODE_ASSIST_ENDPOINT: "https://assist.example",
    });
  });
});

describe("geminiEnvSources", () => {
  it("returns the project and user files that exist, in that order", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-gemini-root-"));
    const home = mkdtempSync(join(tmpdir(), "kit-gemini-home-"));
    try {
      assert.deepEqual(geminiEnvSources(root, home), []);
      mkdirSync(join(root, ".gemini"));
      mkdirSync(join(home, ".gemini"));
      writeFileSync(join(root, ".gemini", ".env"), "OTHER=1\n");
      writeFileSync(join(home, ".gemini", ".env"), "GOOGLE_GEMINI_BASE_URL=https://gw.example\n");
      const s = geminiEnvSources(root, home);
      assert.deepEqual(
        s.map((x) => [x.where, x.env]),
        [
          [".gemini/.env", {}],
          ["~/.gemini/.env", { GOOGLE_GEMINI_BASE_URL: "https://gw.example" }],
        ],
      );
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });

  it("reports the file once when the project is the home directory", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-gemini-home-"));
    try {
      mkdirSync(join(home, ".gemini"));
      writeFileSync(join(home, ".gemini", ".env"), "GOOGLE_GEMINI_BASE_URL=https://gw.example\n");
      assert.deepEqual(
        geminiEnvSources(home, home).map((x) => x.where),
        ["~/.gemini/.env"],
      );
    } finally {
      rmTemp(home);
    }
  });
});
