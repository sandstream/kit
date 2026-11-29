import { it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkExposureSet } from "./check-exposure-set.js";
import { checkSecurityWithProjects, clientExposureExtras } from "./check-projects.js";
import { loadConfig, type kitConfig } from "./config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const KEY = "VITE_PROBE_SECRET_KEY";
const PATTERN = "client-exposed-secret-name";
const CONFIG = ".kit.toml";

function fixture(t: TestContext, lines: string[]) {
  const root = mkdtempSync(join(tmpdir(), "kit-secret-source-"));
  t.after(() => rmTemp(root));
  const path = join(root, CONFIG);
  writeFileSync(path, lines.join("\r\n"));
  return { root, path };
}

async function finding(root: string, config: kitConfig) {
  const row = (await checkExposureSet(root, config)).find(
    (result) => result.name === "client-exposed env names",
  );
  assert.equal(row?.status, "fail");
  assert.equal(row.severity, "high");
  return row;
}

it("uses the active declaration from the snapshot and preserves env evidence", async (t) => {
  const { root, path } = fixture(t, [
    "[secrets.keys]",
    KEY + ' = { source = "env" }',
    "[env.prod.secrets]",
    'notes = """',
    KEY + " = a lookalike in string data",
    '"""',
    '[env."prod".secrets.keys]',
    String.raw`"VITE_PROBE_SECRET_KE\u0059" = { source = "env" }`,
  ]);
  const config = await loadConfig(path, "prod");
  writeFileSync(path, "# This later edit is outside the loaded snapshot.\n");
  writeFileSync(join(root, ".env.example"), "# Example\n" + KEY + "=sample-value\n");

  const row = await finding(root, config);
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [
          { file: ".env.example", line: 2, pattern: PATTERN },
          { file: CONFIG, line: 8, pattern: PATTERN },
        ],
      },
    },
  ]);
  assert.doesNotMatch(JSON.stringify(row), /sample-value|later edit/);
});

it("leaves unsupported or supplied declaration positions unlocated", async (t) => {
  const { root, path } = fixture(t, ["[secrets.keys]", KEY + '.source = "env"']);
  const loaded = await loadConfig(path, "dev");
  const supplied: kitConfig = { secrets: { keys: { [KEY]: { source: "env" } } } };
  assert.deepEqual((await finding(root, loaded)).findingSources, [
    {
      severity: "high",
      evidence: { status: "missing", reported: [{ file: CONFIG, pattern: PATTERN }] },
    },
  ]);
  assert.deepEqual((await finding(root, supplied)).findingSources, [
    { severity: "high", evidence: { status: "missing", reported: [{ pattern: PATTERN }] } },
  ]);
});

it("locates inline keys in an explicitly loaded config under the repository", async (t) => {
  const { root } = fixture(t, ["[secrets.keys]"]);
  const configs = join(root, "configs");
  mkdirSync(configs);
  const path = join(configs, "custom.toml");
  writeFileSync(
    path,
    "# Fixture\r\nsecrets = { keys = { " +
      KEY +
      ' = { source = "env" }, "VITE_OTHER_SECRET_KEY" = { source = "env" } } }\r\n',
  );
  const loaded = await loadConfig(path, "dev");
  const row = await finding(root, loaded);
  assert.deepEqual(
    row.findingSources,
    [2, 2].map((line) => ({
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file: "configs/custom.toml", line, pattern: PATTERN }],
      },
    })),
  );
});

it("does not reuse a location for replaced, mutated or newly added config entries", async (t) => {
  const changed = "VITE_CHANGED_SECRET_KEY";
  const added = "VITE_ADDED_SECRET_KEY";
  const { root, path } = fixture(t, [
    "[secrets.keys]",
    KEY + ' = { source = "env" }',
    changed + ' = { source = "env" }',
  ]);
  const loaded = await loadConfig(path, "dev");
  const keys = loaded.secrets?.keys;
  assert.ok(keys);
  keys[KEY] = { source: "env" };
  keys[changed].ref = "changed";
  keys[added] = { source: "env" };
  const row = await finding(root, loaded);
  assert.deepEqual(
    row.findingSources,
    [KEY, changed, added].map(() => ({
      severity: "high",
      evidence: { status: "missing", reported: [{ pattern: PATTERN }] },
    })),
  );
});

it("uses the loaded root declaration for nested projects with their own config file", async (t) => {
  const { root, path } = fixture(t, [
    "# Root configuration",
    "[secrets.keys." + KEY + "]",
    'source = "env"',
  ]);
  const nested = join(root, "packages", "app");
  mkdirSync(nested, { recursive: true });
  writeFileSync(join(nested, CONFIG), "[secrets.keys]\n\n\n" + KEY + ' = { source = "env" }\n');
  const loaded = await loadConfig(path, "dev");

  const rows = await checkSecurityWithProjects(
    root,
    ["packages/app"],
    async () => [],
    clientExposureExtras(loaded),
  );
  const row = rows.find((result) => result.name === "client-exposed env names [packages/app]");
  assert.equal(row?.status, "fail");
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: { status: "located", locations: [{ file: CONFIG, line: 2, pattern: PATTERN }] },
    },
  ]);
});
