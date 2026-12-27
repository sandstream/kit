/**
 * `kit triage npm` reads npm registry provenance metadata (`dist.attestations`) and flags
 * platform-specific prebuilt binary packages in `optionalDependencies` when provenance is absent
 * (decision-sweep-2026-12-04 Wave 3 items 3.1 and 3.2).
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { warmPython } from "./python-warmup.test-support.js";

before(() => warmPython());

const exec = promisify(execFile);
const TRIAGE_PY = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  "triage",
  "scripts",
  "triage.py",
);
const OLD = new Date(Date.now() - 900 * 86_400_000).toISOString();

const pkg = (versionMeta: Record<string, unknown>) => ({
  "dist-tags": { latest: "1.0.0" },
  versions: { "1.0.0": { version: "1.0.0", license: "MIT", ...versionMeta } },
  time: { created: OLD, "1.0.0": OLD },
  maintainers: [{ name: "a" }, { name: "b" }],
});

const PACKAGES: Record<string, unknown> = {
  "with-provenance": pkg({
    dist: {
      attestations: {
        url: "https://registry.npmjs.org/-/npm/v1/attestations/with-provenance@1.0.0",
        provenance: { predicateType: "https://slsa.dev/provenance/v1" },
      },
    },
    optionalDependencies: {
      "@scope/bin-darwin-arm64": "1.0.0",
      "@scope/bin-linux-x64-gnu": "1.0.0",
    },
  }),
  "bins-no-provenance": pkg({
    dist: {},
    optionalDependencies: {
      "@scope/bin-darwin-arm64": "1.0.0",
      "@scope/bin-win32-x64-msvc": "1.0.0",
    },
  }),
  "plain-no-provenance": pkg({ dist: {} }),
};

/** A SLSA v1 statement that says `repo` built the package. */
const builtFrom = (repo: string) => {
  const workflow = {
    repository: `https://github.com/${repo}`,
    ref: "refs/heads/main",
    path: "r.yml",
  };
  const predicate = { buildDefinition: { externalParameters: { workflow } } };
  const payload = Buffer.from(JSON.stringify({ predicate })).toString("base64");
  const predicateType = "https://slsa.dev/provenance/v1";
  return { attestations: [{ predicateType, bundle: { dsseEnvelope: { payload } } }] };
};
for (const [name, repo] of [
  ["same-project", "acme/tool"],
  ["other-project", "someone/else"],
] as const) {
  PACKAGES[name] = pkg({
    name,
    repository: { type: "git", url: "git+https://github.com/Acme/tool.git" },
    dist: { attestations: { provenance: { predicateType: "https://slsa.dev/provenance/v1" } } },
  });
  PACKAGES[`-/npm/v1/attestations/${name}@1.0.0`] = builtFrom(repo);
}

let server: Server;
let base = "";
before(async () => {
  server = createServer((req, res) => {
    const name = decodeURIComponent((req.url ?? "").slice(1));
    const body = PACKAGES[name];
    res.writeHead(body ? 200 : 404, { "content-type": "application/json" });
    res.end(JSON.stringify(body ?? { error: "not found" }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
});
after(() => server.close());

async function triage(t: { skip(m: string): void }, name: string): Promise<string | null> {
  try {
    const run = await exec("python3", ["-I", TRIAGE_PY, "npm", name], {
      env: { ...process.env, KIT_NPM_REGISTRY: base, KIT_OSV_API: base },
      timeout: 30_000,
    });
    return run.stdout;
  } catch (err) {
    const e = err as { code?: string | number; stdout?: string };
    if (e.code === "ENOENT") {
      t.skip("python3 not installed");
      return null;
    }
    return e.stdout ?? "";
  }
}

describe("kit triage npm: provenance and optionalDependencies binaries", () => {
  it("reports declared SLSA provenance and lists optionalDependencies binaries without warning", async (t) => {
    const out = await triage(t, "with-provenance");
    if (out === null) return;
    assert.match(
      out,
      /provenance: npm registry declares attestation \(https:\/\/slsa\.dev\/provenance\/v1/,
    );
    assert.match(out, /prebuilt platform binaries in optionalDependencies \(2\):/);
    assert.doesNotMatch(out, /without npm provenance attestation/);
  });

  it("warns when platform-specific optionalDependencies binaries have no npm provenance", async (t) => {
    const out = await triage(t, "bins-no-provenance");
    if (out === null) return;
    assert.match(out, /provenance: none declared in npm registry metadata/);
    assert.match(out, /prebuilt platform binaries in optionalDependencies \(2\):/);
    assert.match(out, /without npm provenance attestation/);
  });

  it("emits a fact line and no warning for plain JS packages without provenance", async (t) => {
    const out = await triage(t, "plain-no-provenance");
    if (out === null) return;
    assert.match(out, /provenance: none declared in npm registry metadata/);
    assert.doesNotMatch(out, /optionalDependencies/);
    assert.doesNotMatch(out, /without npm provenance attestation/);
  });

  it("warns when the provenance was built in another project than the package names", async (t) => {
    const other = await triage(t, "other-project");
    const same = await triage(t, "same-project");
    if (other === null || same === null) return;
    assert.match(other, /names github:acme\/tool, but it was built from github:someone\/else/);
    assert.match(
      same,
      /provenance: built from https:\/\/github\.com\/acme\/tool refs\/heads\/main/,
    );
    assert.doesNotMatch(same, /provenance does not match/);
  });
});
