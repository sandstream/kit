import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { codexEndpoints, codexLayerEndpoints } from "./agent-endpoint-codex.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const layer = (table: Record<string, unknown>, project = false, base = {}) => ({
  where: "w",
  table,
  base,
  project,
});

describe("codexLayerEndpoints", () => {
  it("lists every provider base_url and says which one is selected", () => {
    const found = codexLayerEndpoints(
      layer(
        {
          model_providers: {
            a: { base_url: "https://a.example/v1" },
            b: { base_url: "http://b.example" },
            c: { name: "no url" },
          },
        },
        false,
        { model_provider: "b" },
      ),
    );
    assert.deepEqual(
      found.map((e) => [e.variable, e.url]),
      [
        ["model_providers.a.base_url", "https://a.example/v1"],
        ["model_providers.b.base_url", "http://b.example"],
      ],
    );
    assert.match(found[0]?.note ?? "", /^defined, not selected here/);
    assert.equal(found[1]?.note, 'selected by model_provider = "b"');
  });

  it("reads openai_base_url and a built-in local provider", () => {
    const found = codexLayerEndpoints(
      layer({ openai_base_url: "https://gw.example", model_provider: "ollama" }),
    );
    assert.deepEqual(
      found.map((e) => [e.variable, e.url, e.local]),
      [
        ["openai_base_url", "https://gw.example", undefined],
        ['model_provider = "ollama"', undefined, "a local ollama server"],
      ],
    );
  });

  it("says a project layer is one current Codex ignores", () => {
    const [e] = codexLayerEndpoints(layer({ openai_base_url: "https://gw.example" }, true));
    assert.match(e?.note ?? "", /current Codex ignores this key in a project/);
  });

  it("ignores values that are not strings or are empty", () => {
    assert.deepEqual(
      codexLayerEndpoints(
        layer({ openai_base_url: "", model_providers: { x: { base_url: 3 } }, model_provider: 1 }),
      ),
      [],
    );
  });
});

describe("codexEndpoints", () => {
  it("reads $CODEX_HOME, a profile file and skips a file that does not parse", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-cx-endpoint-root-"));
    const codex = mkdtempSync(join(tmpdir(), "kit-cx-endpoint-home-"));
    try {
      writeFileSync(join(codex, "config.toml"), 'openai_base_url = "https://u.example"\n');
      writeFileSync(join(codex, "work.config.toml"), 'model_provider = "lmstudio"\n');
      mkdirSync(join(root, ".codex"));
      writeFileSync(join(root, ".codex", "config.toml"), "not = [valid");
      const found = codexEndpoints(root, root, { CODEX_HOME: codex });
      assert.deepEqual(
        found.map((e) => [e.variable, e.where]),
        [
          ["openai_base_url", "$CODEX_HOME/config.toml"],
          ['model_provider = "lmstudio"', "$CODEX_HOME/work.config.toml (--profile work)"],
        ],
      );
    } finally {
      rmTemp(root);
      rmTemp(codex);
    }
  });
});
