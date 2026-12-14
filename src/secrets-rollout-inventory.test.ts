import assert from "node:assert/strict";
import { it } from "node:test";
import { kitConfigSchema, type kitConfig } from "./config.js";
import { rolloutInventory } from "./secrets-rollout-inventory.js";

it("validates destination names in base and override declarations", () => {
  const config = (consumers: unknown) => ({
    secrets: { keys: { TOKEN: { source: "env", consumers } } },
  });
  const valid = ["local:laptop", "server:api-1", "cloud:aws.prod", "ci:github_org"];
  assert.ok(kitConfigSchema.safeParse(config(valid)).success);
  for (const bad of [
    "api",
    ["unknown:x"],
    ["server:"],
    ["ci:x\ny"],
    ["cloud:https://example.invalid"],
    [1],
  ]) {
    assert.ok(!kitConfigSchema.safeParse(config(bad)).success);
    assert.ok(!kitConfigSchema.safeParse({ env: { prod: config(bad) } }).success);
  }
});

it("respects overrides, inheritance and unmapped keys without reading values", () => {
  const secret = {
    source: "config" as const,
    get value(): string {
      throw Error("read secret");
    },
  };
  const secrets = { keys: { TOKEN: secret } };
  const prod = {
    secrets: { keys: { TOKEN: { source: "vault" as const, consumers: ["server:a", "server:a"] } } },
  };
  const config: kitConfig = { secrets, env: { prod, test: {}, empty: { secrets: {} } } };
  const base = { name: "TOKEN", source: "config", consumers: [] };
  assert.deepEqual(rolloutInventory(config, process.cwd()), [
    { ...base, environment: "dev" },
    { name: "TOKEN", source: "vault", environment: "prod", consumers: ["server:a"] },
    { ...base, environment: "test" },
  ]);
});

it("includes Vercel projects, build-time names and unresolved sources", () => {
  const prod = { project: "app", required: ["TOKEN"] };
  const canary = { project: "app:2", required: ["TOKEN"] };
  const vercel = {
    scope: "org",
    team_id: "team",
    build_time: ["ASSET"],
    environments: { prod, canary },
  };
  const rows = rolloutInventory({ deploy: { vercel } }, process.cwd());
  const ids = rows.map((k) => [k.environment, k.name, k.source, ...k.consumers]);
  const live = "cloud:vercel:org:team:app:prod:production";
  const test = "cloud:vercel:org:team:app%3A2:canary:";
  assert.deepEqual(ids, [
    ["canary", "ASSET", "unknown", test],
    ["canary", "TOKEN", "unknown", test],
    ["prod", "ASSET", "unknown", live],
    ["prod", "TOKEN", "unknown", live],
  ]);
});
