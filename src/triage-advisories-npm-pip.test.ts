/**
 * `kit triage npm react-server-dom-webpack@19.0.0` passed with no advisory line, though that exact
 * version carries CVE-2025-55182 (React2Shell, GHSA-fv66-9v8q-g76r, fixed in 19.0.1). The gem, cargo
 * and go triages asked OSV for the triaged version; npm and pip did not (kit-research
 * react2shell-llm-key-theft-vs-kit).
 *
 * These run the real triage.py against one local fixture that answers as the npm registry, PyPI and
 * OSV (`KIT_OSV_API` is the air-gap mirror override), so nothing here reaches the network.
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
const RECENT = new Date(Date.now() - 60 * 86_400_000).toISOString();

const npmDoc = (versions: string[]) => ({
  "dist-tags": { latest: versions[versions.length - 1] },
  versions: Object.fromEntries(versions.map((v) => [v, { version: v, license: "MIT" }])),
  time: { created: OLD, ...Object.fromEntries(versions.map((v) => [v, RECENT])) },
  maintainers: [{ name: "a" }, { name: "b" }],
});
const pypiDoc = (versions: string[]) => ({
  info: {
    version: versions[versions.length - 1],
    license: "MIT",
    author_email: "A <a@example.test>, B <b@example.test>",
  },
  releases: Object.fromEntries(
    versions.map((v) => [v, [{ upload_time_iso_8601: RECENT, yanked: false }]]),
  ),
});

const REACT2SHELL = {
  id: "GHSA-fv66-9v8q-g76r",
  aliases: ["CVE-2025-55182"],
  affected: [
    {
      package: { name: "react-server-dom-webpack", ecosystem: "npm" },
      ranges: [
        {
          type: "SEMVER",
          events: [
            { introduced: "19.0.0" },
            { fixed: "19.0.1" },
            { introduced: "19.1.0" },
            { fixed: "19.1.2" },
          ],
        },
      ],
    },
  ],
};
const PIP_VULN = {
  id: "PYSEC-2099-1",
  aliases: ["CVE-2099-0001"],
  affected: [
    {
      package: { name: "vuln-lib", ecosystem: "PyPI" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0.1" }] }],
    },
  ],
};

const REGISTRY: Record<string, unknown> = {
  "/react-server-dom-webpack": npmDoc(["19.0.0", "19.0.1", "19.1.2"]),
  "/clean-npm": npmDoc(["1.0.0"]),
  "/split-npm": npmDoc(["1.0.0"]),
  "/evil-npm": npmDoc(["1.0.0"]),
  "/pypi/vuln-lib/json": pypiDoc(["2.0.0", "2.0.1"]),
};

/** OSV answers keyed by `ecosystem:name@version`; anything else has no advisories. */
const OSV: Record<string, unknown> = {
  "npm:react-server-dom-webpack@19.0.0": { vulns: [REACT2SHELL] },
  "npm:evil-npm@1.0.0": { vulns: [{ id: "MAL-2099-7" }], next_page_token: "t" },
  "npm:split-npm@1.0.0": { vulns: [], next_page_token: "t" },
  "PyPI:vuln-lib@2.0.0": { vulns: [PIP_VULN] },
};

const queries: unknown[] = [];
let server: Server;
let base = "";
before(async () => {
  server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c: Buffer) => (raw += c.toString("utf8")));
    req.on("end", () => {
      let body: unknown;
      if (req.method === "POST" && req.url === "/v1/query") {
        const q = JSON.parse(raw) as {
          package: { name: string; ecosystem: string };
          version: string;
        };
        queries.push(q);
        body = OSV[`${q.package.ecosystem}:${q.package.name}@${q.version}`] ?? {};
      } else {
        body = REGISTRY[req.url ?? ""];
      }
      res.writeHead(body ? 200 : 404, { "content-type": "application/json" });
      res.end(JSON.stringify(body ?? { error: "not found" }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
});
after(() => server.close());

async function triage(
  t: { skip(m: string): void },
  type: "npm" | "pip",
  target: string,
  osv: string | null = base,
  extra: Record<string, string> = {},
): Promise<string | null> {
  const env: NodeJS.ProcessEnv = { ...process.env, KIT_NPM_REGISTRY: base, KIT_PYPI_INDEX: base };
  delete env.KIT_AIRGAP;
  delete env.KIT_OSV_API;
  delete env.KIT_GITHUB_API;
  delete env.KIT_DOCKER_REGISTRY;
  if (osv !== null) env.KIT_OSV_API = osv;
  try {
    const run = await exec("python3", ["-I", TRIAGE_PY, type, target], {
      env: { ...env, ...extra },
      timeout: 30_000,
    });
    return run.stdout;
  } catch (err) {
    const e = err as { code?: string | number; stdout?: string };
    if (e.code === "ENOENT") {
      t.skip("python3 not installed: triage.py's own behaviour is NOT verified in this run");
      return null;
    }
    throw err;
  }
}

describe("kit triage npm|pip: known advisories for the triaged version (OSV)", () => {
  it("warns on React2Shell at the pinned version, with the advisory id and the first fix", async (t) => {
    const out = await triage(t, "npm", "react-server-dom-webpack@19.0.0");
    if (out === null) return;
    assert.match(
      out,
      /! WARNING: known vulnerabilities in 19\.0\.0 \(OSV\): GHSA-fv66-9v8q-g76r \(CVE-2025-55182\) fixed in 19\.0\.1/,
    );
    assert.ok(
      queries.some(
        (q) =>
          JSON.stringify(q) ===
          JSON.stringify({
            package: { name: "react-server-dom-webpack", ecosystem: "npm" },
            version: "19.0.0",
          }),
      ),
      "OSV is asked about the exact version triaged, not latest",
    );
  });

  it("asks about the version triaged: latest of the same package is clean", async (t) => {
    const out = await triage(t, "npm", "react-server-dom-webpack");
    if (out === null) return;
    assert.doesNotMatch(out, /known vulnerabilities/);
    assert.match(out, /\. advisories: none known to OSV for 19\.1\.2/);
    assert.match(out, /Probes declared unavailable: 0/);
  });

  it("warns on a pip pin with a known advisory, and names the first fix", async (t) => {
    const out = await triage(t, "pip", "vuln-lib==2.0.0");
    if (out === null) return;
    assert.match(
      out,
      /! WARNING: known vulnerabilities in 2\.0\.0 \(OSV\): PYSEC-2099-1 \(CVE-2099-0001\) fixed in 2\.0\.1/,
    );
    assert.match(out, /TRIAGE PASSED/);
  });

  it("fails a version OSV lists as a malicious package", async (t) => {
    const out = await triage(t, "npm", "evil-npm@1.0.0");
    if (out === null) return;
    assert.match(out, /x CRITICAL: malicious package: MAL-2099-7 \(OSV\)/);
    assert.match(out, /TRIAGE FAILED/);
  });

  it("says none only when OSV answered", async (t) => {
    const out = await triage(t, "npm", "clean-npm");
    if (out === null) return;
    assert.match(out, /\. advisories: none known to OSV for 1\.0\.0/);
    const split = await triage(t, "npm", "split-npm");
    assert.match(
      split ?? "",
      /~ NOT CHECKED: advisories -- unknown/,
      "a split answer is not whole",
    );
  });

  it("an unreachable OSV is advisories: unknown, never none", async (t) => {
    for (const [type, target] of [
      ["npm", "react-server-dom-webpack@19.0.0"],
      ["pip", "vuln-lib==2.0.0"],
    ] as const) {
      const out = await triage(t, type, target, "http://127.0.0.1:9");
      if (out === null) return;
      assert.match(out, /~ NOT CHECKED: advisories -- unknown: OSV could not be queried/);
      assert.doesNotMatch(out, /advisories: none/);
      assert.match(out, /Probes declared unavailable: 1/);
    }
  });
});

describe("kit triage npm|pip: air-gap keeps the package name off the public OSV host", () => {
  it("air-gap on and no KIT_OSV_API: no OSV request, advisories not checked", async (t) => {
    const before = queries.length;
    const out = await triage(t, "npm", "react-server-dom-webpack@19.0.0", null, {
      KIT_AIRGAP: "1",
    });
    if (out === null) return;
    assert.match(
      out,
      /~ NOT CHECKED: advisories -- unknown: OSV not asked, air-gap is on and no KIT_OSV_API mirror is named/,
    );
    assert.doesNotMatch(out, /advisories: none/);
    assert.equal(queries.length, before, "no OSV query was made");
  });

  it("air-gap on with KIT_OSV_API: the mirror is asked", async (t) => {
    const before = queries.length;
    const out = await triage(t, "pip", "vuln-lib==2.0.0", base, { KIT_AIRGAP: "1" });
    if (out === null) return;
    assert.match(out, /known vulnerabilities in 2\.0\.0 \(OSV\): PYSEC-2099-1/);
    assert.equal(queries.length, before + 1, "the KIT_OSV_API mirror answered");
  });

  it("a registry mirror without KIT_OSV_API: no OSV request, advisories not checked", async (t) => {
    const before = queries.length;
    for (const [type, target, mirror] of [
      ["npm", "react-server-dom-webpack@19.0.0", "KIT_NPM_REGISTRY"],
      ["pip", "vuln-lib==2.0.0", "KIT_NPM_REGISTRY"],
    ] as const) {
      const out = await triage(t, type, target, null);
      if (out === null) return;
      assert.match(
        out,
        new RegExp(
          `NOT CHECKED: advisories -- unknown: OSV not asked, ${mirror} names a registry mirror`,
        ),
      );
      assert.doesNotMatch(out, /advisories: none/);
    }
    assert.equal(queries.length, before, "no OSV query was made");
  });
});
