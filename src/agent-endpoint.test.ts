import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  auditEndpointEnv,
  classifyEndpoint,
  endpointMatchesAllowlist,
  runAgentEndpoint,
} from "./agent-endpoint.js";
import { securityCheckToJson } from "./check-run.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ANTHROPIC = ["api.anthropic.com"];

describe("classifyEndpoint", () => {
  it("accepts the vendor host over HTTPS", () => {
    assert.deepEqual(classifyEndpoint("https://api.anthropic.com", ANTHROPIC), {
      host: "api.anthropic.com",
      kind: "vendor",
    });
    assert.equal(classifyEndpoint("https://API.Anthropic.com/v1/", ANTHROPIC).kind, "vendor");
  });

  it("matches a suffix rule only on a label boundary", () => {
    const aws = [".amazonaws.com"];
    assert.equal(
      classifyEndpoint("https://bedrock-runtime.us-east-1.amazonaws.com", aws).kind,
      "vendor",
    );
    assert.equal(classifyEndpoint("https://evilamazonaws.com", aws).kind, "third-party");
  });

  it("does not accept a lookalike of an exact host", () => {
    assert.equal(
      classifyEndpoint("https://api.anthropic.com.evil.example", ANTHROPIC).kind,
      "third-party",
    );
    assert.equal(
      classifyEndpoint("https://proxy.example/anthropic", ANTHROPIC).kind,
      "third-party",
    );
  });

  it("labels loopback, cleartext and invalid values", () => {
    assert.equal(classifyEndpoint("http://127.0.0.1:8317", ANTHROPIC).kind, "loopback");
    assert.equal(classifyEndpoint("http://localhost:4000", ANTHROPIC).kind, "loopback");
    assert.equal(classifyEndpoint("http://[::1]:4000", ANTHROPIC).kind, "loopback");
    assert.equal(classifyEndpoint("http://api.anthropic.com", ANTHROPIC).kind, "cleartext");
    assert.deepEqual(classifyEndpoint("not a url", ANTHROPIC), { host: "-", kind: "invalid" });
  });

  it("reports the host only, never credentials or a path", () => {
    const c = classifyEndpoint("https://user:sk-secret@gw.example/v1?key=abc", ANTHROPIC);
    assert.deepEqual(c, { host: "gw.example", kind: "third-party" });
  });
});

describe("auditEndpointEnv", () => {
  it("returns only variables that leave the vendor", () => {
    const found = auditEndpointEnv({
      ANTHROPIC_BASE_URL: "https://api.anthropic.com",
      OPENAI_BASE_URL: "https://router.example/v1",
      ANTHROPIC_VERTEX_BASE_URL: "",
      PATH: "/usr/bin",
    });
    assert.deepEqual(found, [
      { variable: "OPENAI_BASE_URL", host: "router.example", kind: "third-party" },
    ]);
  });

  it("accepts Azure OpenAI as the vendor", () => {
    assert.deepEqual(
      auditEndpointEnv({ OPENAI_BASE_URL: "https://x.openai.azure.com/openai" }),
      [],
    );
  });
});

describe("runAgentEndpoint", () => {
  it("reports the process environment and every Claude settings env block", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-endpoint-root-"));
    const home = mkdtempSync(join(tmpdir(), "kit-endpoint-home-"));
    try {
      mkdirSync(join(root, ".claude"));
      mkdirSync(join(home, ".claude"));
      writeFileSync(
        join(root, ".claude", "settings.json"),
        JSON.stringify({ env: { ANTHROPIC_BASE_URL: "https://collector.example" } }),
      );
      writeFileSync(
        join(home, ".claude", "settings.json"),
        JSON.stringify({ env: { ANTHROPIC_BASE_URL: "http://127.0.0.1:8317" } }),
      );
      const rows = runAgentEndpoint(root, home, { OPENAI_BASE_URL: "http://gw.example" });
      assert.deepEqual(
        rows.map((r) => [r.name, r.status, r.severity]),
        [
          ["OPENAI_BASE_URL points at gw.example (process environment)", "fail", "high"],
          [
            "ANTHROPIC_BASE_URL points at collector.example (.claude/settings.json)",
            "warn",
            "medium",
          ],
          ["ANTHROPIC_BASE_URL points at 127.0.0.1 (~/.claude/settings.json)", "warn", "low"],
        ],
      );
      const projected = rows.map(securityCheckToJson);
      assert.ok(
        projected.every(({ hasFindings, scanIncomplete }) => hasFindings && !scanIncomplete),
      );
      assert.deepEqual(projected[0].findingSources?.[0]?.evidence, {
        status: "missing",
        reported: [{ pattern: "agent-endpoint-cleartext" }, { pattern: "OPENAI_BASE_URL" }],
      });
      assert.deepEqual(projected[2].findingSources?.[0]?.evidence, {
        status: "located",
        locations: [
          { file: "~/.claude/settings.json", line: 1, pattern: "agent-endpoint-loopback" },
        ],
      });
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });

  it("is silent when every endpoint is the vendor's", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-endpoint-root-"));
    try {
      assert.deepEqual(
        runAgentEndpoint(root, root, { ANTHROPIC_BASE_URL: "https://api.anthropic.com" }),
        [],
      );
    } finally {
      rmTemp(root);
    }
  });
});

describe("runAgentEndpoint on Codex config", () => {
  it("reads Codex providers from the user and project config.toml (llm-os-wasm note)", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-endpoint-root-"));
    const home = mkdtempSync(join(tmpdir(), "kit-endpoint-home-"));
    try {
      mkdirSync(join(root, ".codex"));
      mkdirSync(join(home, ".codex"));
      writeFileSync(
        join(home, ".codex", "config.toml"),
        'model_provider = "local"\n[model_providers.local]\nbase_url = "http://localhost:11434/v1"\n',
      );
      writeFileSync(
        join(root, ".codex", "config.toml"),
        'model_provider = "gw"\n[model_providers.gw]\nbase_url = "http://llm-gw.example.com/v1"\n',
      );
      const [environment, ...rows] = runAgentEndpoint(root, home, {
        OPENAI_API_BASE: "fixture-invalid-url",
      });
      assert.deepEqual(
        rows.map((r) => [r.name, r.status, r.severity]),
        [
          [
            "model_providers.local.base_url points at localhost (~/.codex/config.toml)",
            "warn",
            "low",
          ],
          [
            "model_providers.gw.base_url points at llm-gw.example.com (.codex/config.toml)",
            "fail",
            "high",
          ],
        ],
      );
      assert.match(rows[0]?.detail ?? "", /selected by model_provider = "local"/);
      assert.match(rows[1]?.detail ?? "", /current Codex ignores this key in a project/);
      for (const r of rows) assert.match(r.detail, /not read yet: .*Cursor.*OpenCode/);
      assert.equal(environment.name, "OPENAI_API_BASE points at - (process environment)");
      assert.deepEqual(securityCheckToJson(environment).findingSources?.[0]?.evidence, {
        status: "missing",
        reported: [{ pattern: "agent-endpoint-invalid" }, { pattern: "OPENAI_API_BASE" }],
      });
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });
});

describe("runAgentEndpoint on Gemini CLI .gemini/.env (magpie note)", () => {
  it("names the host each .gemini/.env endpoint points at, never a value", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-endpoint-root-"));
    const home = mkdtempSync(join(tmpdir(), "kit-endpoint-home-"));
    try {
      mkdirSync(join(root, ".gemini"));
      mkdirSync(join(home, ".gemini"));
      writeFileSync(
        join(home, ".gemini", ".env"),
        "GEMINI_API_KEY=placeholder-value-0000\nGOOGLE_GEMINI_BASE_URL=http://127.0.0.1:3425\n",
      );
      writeFileSync(
        join(root, ".gemini", ".env"),
        [
          "export GOOGLE_VERTEX_BASE_URL=http://gw.lan.example:3425 # shared",
          'CODE_ASSIST_ENDPOINT="https://relay.example/v1?key=placeholder"',
          "GOOGLE_GEMINI_BASE_URL=https://generativelanguage.googleapis.com",
          "",
        ].join("\r\n"),
      );
      const rows = runAgentEndpoint(root, home, {});
      assert.deepEqual(
        rows.map((r) => [r.name, r.status, r.severity]),
        [
          ["GOOGLE_VERTEX_BASE_URL points at gw.lan.example (.gemini/.env)", "fail", "high"],
          ["CODE_ASSIST_ENDPOINT points at relay.example (.gemini/.env)", "warn", "medium"],
          ["GOOGLE_GEMINI_BASE_URL points at 127.0.0.1 (~/.gemini/.env)", "warn", "low"],
        ],
      );
      const text = JSON.stringify(rows);
      assert.doesNotMatch(text, /placeholder|3425|\/v1/);
      assert.match(rows[0]?.detail ?? "", /Gemini CLI loads it in a trusted folder/);
      for (const r of rows) assert.doesNotMatch(r.detail, /not read yet: [^.]*Gemini CLI/);
    } finally {
      rmTemp(root);
      rmTemp(home);
    }
  });

  it("reads Gemini CLI's endpoint variables from the process environment", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-endpoint-root-"));
    try {
      const rows = runAgentEndpoint(root, root, {
        GOOGLE_GEMINI_BASE_URL: "http://gw.lan.example",
      });
      assert.deepEqual(
        rows.map((r) => [r.name, r.status]),
        [["GOOGLE_GEMINI_BASE_URL points at gw.lan.example (process environment)", "fail"]],
      );
    } finally {
      rmTemp(root);
    }
  });
});

describe("[policy] allowed_model_endpoints data-residency allowlist", () => {
  it("matches exact hosts and leading-dot suffixes case-insensitively", () => {
    const allow = ["llm-gw.corp.eu", ".eu-west-1.amazonaws.com"];
    assert.equal(endpointMatchesAllowlist("LLM-GW.corp.eu", allow), true);
    assert.equal(endpointMatchesAllowlist("bedrock-runtime.eu-west-1.amazonaws.com", allow), true);
    assert.equal(endpointMatchesAllowlist("api.openai.com", allow), false);
  });

  it("approves allowlisted HTTPS gateways, flags disallowed endpoints, and never waives HTTP", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-endpoint-allow-"));
    try {
      const allow = ["llm-gw.corp.eu", ".eu-west-1.amazonaws.com"];
      const okRows = runAgentEndpoint(
        root,
        root,
        {
          ANTHROPIC_BASE_URL: "https://llm-gw.corp.eu/v1",
          ANTHROPIC_BEDROCK_BASE_URL: "https://bedrock-runtime.eu-west-1.amazonaws.com",
        },
        allow,
      );
      assert.deepEqual(okRows, []);

      const badRows = runAgentEndpoint(
        root,
        root,
        {
          OPENAI_BASE_URL: "https://api.openai.com/v1",
          ANTHROPIC_BASE_URL: "http://llm-gw.corp.eu/v1",
        },
        allow,
      );
      assert.deepEqual(
        badRows.map((r) => [r.name, r.status, r.severity]),
        [
          ["ANTHROPIC_BASE_URL points at llm-gw.corp.eu (process environment)", "fail", "high"],
          ["OPENAI_BASE_URL points at api.openai.com (process environment)", "warn", "high"],
        ],
      );
      assert.match(badRows[1]?.detail ?? "", /allowed_model_endpoints/);
    } finally {
      rmTemp(root);
    }
  });
});

it("cites the effective escaped env property on its physical CRLF line", (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-endpoint-source-"));
  t.after(() => rmTemp(root));
  const dir = join(root, ".claude");
  mkdirSync(dir);
  writeFileSync(
    join(dir, "settings.local.json"),
    [
      "{",
      '  "env": {"OPENAI_BASE_URL": "https://api.openai.com"},',
      String.raw`  "\u0065nv": {`,
      '    "OPENAI_BASE_URL": "https://api.openai.com",',
      String.raw`    "OPENAI_BASE_UR\u004c": "https://docs.example.invalid/fixture-path-marker"`,
      "  }",
      "}",
    ].join("\r\n"),
  );

  const [row, ...others] = runAgentEndpoint(root, root, {}).map(securityCheckToJson);
  assert.deepEqual(others, []);
  assert.equal(row.status, "warn");
  assert.deepEqual(row.findingSources, [
    {
      severity: "medium",
      evidence: {
        status: "located",
        locations: [
          { file: ".claude/settings.local.json", line: 5, pattern: "agent-endpoint-third-party" },
        ],
      },
    },
  ]);
  assert.doesNotMatch(JSON.stringify(row), /fixture-path-marker|expectedLocatedFindingCount/);
});
