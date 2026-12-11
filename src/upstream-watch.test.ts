import { describe, it } from "node:test";
import assert from "node:assert";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  evaluate,
  needsAttention,
  normalizePath,
  observe,
  renderContract,
  renderJson,
  renderReport,
  versionsDiffer,
  type FetchJson,
  type WatchEntry,
  type WatchResult,
} from "./upstream-watch.js";

const ROOT = join(import.meta.dirname, "..");
const fake =
  (responses: Record<string, unknown>): FetchJson =>
  async (url) => {
    if (!(url in responses)) throw new Error(`GET ${url} returned HTTP 404`);
    return responses[url];
  };

describe("versionsDiffer", () => {
  it("compares at the tracked granularity", () => {
    assert.strictEqual(versionsDiffer("5.1.2", "5.4.2", "major"), false);
    assert.strictEqual(versionsDiffer("5.1.2", "5.4.2", "minor"), true);
    assert.strictEqual(versionsDiffer("v2.15.1", "2.15.1"), false);
    assert.strictEqual(versionsDiffer("17.5.0", "23.0.1", "major"), true);
  });

  it("treats a 0.x minor as the major step", () => {
    assert.strictEqual(versionsDiffer("v0.3.10", "v0.3.200", "major"), false);
    assert.strictEqual(versionsDiffer("v0.3.10", "v0.4.0", "major"), true);
  });

  it("compares non-numeric versions exactly", () => {
    assert.strictEqual(versionsDiffer("nightly", "nightly"), false);
    assert.strictEqual(versionsDiffer("nightly", "stable"), true);
  });
});

describe("normalizePath", () => {
  it("makes code templates and spec parameters comparable", () => {
    assert.strictEqual(
      normalizePath("/v9/projects/${encodeURIComponent(id)}/env"),
      normalizePath("/v9/projects/{idOrName}/env"),
    );
    assert.strictEqual(normalizePath("/v1/projects/?limit=1"), "/v1/projects");
  });
});

describe("observe", () => {
  it("reads npm latest and reports a deprecated latest as dead", async () => {
    const o = await observe(
      { kind: "npm", package: "@scope/tool" },
      fake({
        "https://registry.npmjs.org/%40scope%2Ftool": {
          "dist-tags": { latest: "2.0.0" },
          versions: { "2.0.0": { deprecated: "use other-tool" } },
        },
      }),
    );
    assert.strictEqual(o.version, "2.0.0");
    assert.match(o.dead[0], /deprecated: use other-tool/);
  });

  it("reports an archived GitHub repo as dead", async () => {
    const o = await observe(
      { kind: "github-release", repo: "o/r" },
      fake({
        "https://api.github.com/repos/o/r": { archived: true },
        "https://api.github.com/repos/o/r/releases/latest": { tag_name: "v1.2.3" },
        "https://api.github.com/repos/o/r/releases?per_page=100": [],
      }),
    );
    assert.deepStrictEqual([o.version, o.dead], ["v1.2.3", ["o/r is archived"]]);
  });

  it("reports a pinned API version that left the supported list as dead", async () => {
    const url = "https://api.snyk.io/rest/openapi";
    const live = await observe(
      { kind: "api-versions", url, pinned: "2024-10-15" },
      fake({ [url]: ["2024-10-15", "2026-03-25", "2026-04-01~beta"] }),
    );
    assert.deepStrictEqual([live.version, live.dead], ["2026-03-25", []]);
    const gone = await observe(
      { kind: "api-versions", url, pinned: "2022-11-28" },
      fake({ [url]: ["2026-03-25"] }),
    );
    assert.match(gone.dead[0], /2022-11-28 is no longer listed/);
  });

  it("reports a called path missing from the spec as dead, unless acknowledged", async () => {
    const url = "https://openapi.vercel.sh/";
    const fetchJson = fake({ [url]: { paths: { "/v10/projects/{id}/env": {} } } });
    const o = await observe(
      {
        kind: "openapi-paths",
        url,
        paths: ["/v10/projects/{x}/env", "/v9/projects", "/v6/deployments"],
        acknowledged: { "/v6/deployments": "still served" },
      },
      fetchJson,
    );
    assert.deepStrictEqual(o.dead, ["/v9/projects is absent from the vendor's published spec"]);
    assert.match(
      o.notes[0],
      /\/v6\/deployments absent from the spec \(acknowledged: still served\)/,
    );
  });
});

describe("observe refuses what it should not touch", () => {
  const never: FetchJson = async () => {
    throw new Error("must not be fetched");
  };

  it("refuses a host outside WATCH_HOSTS before fetching", async () => {
    await assert.rejects(
      observe({ kind: "api-versions", url: "https://evil.example/versions", pinned: "x" }, never),
      /not an https URL on a watched host/,
    );
    await assert.rejects(
      observe({ kind: "openapi-paths", url: "http://openapi.vercel.sh/", paths: [] }, never),
      /not an https URL on a watched host/,
    );
  });

  it("refuses a malformed package name or repo before building a URL", async () => {
    await assert.rejects(observe({ kind: "pypi", package: "../x" }, never), /malformed name/);
    await assert.rejects(
      observe({ kind: "github-release", repo: "o/r/../../x" }, never),
      /malformed name/,
    );
  });

  it("refuses a version string that does not look like a version", async () => {
    const fetchJson = fake({
      "https://pypi.org/pypi/x/json": { info: { version: "1.0 <img src=x>" } },
    });
    await assert.rejects(observe({ kind: "pypi", package: "x" }, fetchJson), /malformed version/);
  });
});

describe("evaluate", () => {
  const entry = (over: Partial<WatchEntry> = {}): WatchEntry => ({
    id: "x",
    owner: "f.ts",
    source: { kind: "npm", package: "x" },
    ...over,
  });
  const seen = (version: string) => ({ version, dead: [], notes: [] });

  it("never passes a failed lookup", () => {
    const r = evaluate(entry(), null, "HTTP 401");
    assert.deepStrictEqual([r.state, r.detail], ["lookup-failed", "HTTP 401"]);
  });

  it("distinguishes unobserved, unchanged and changed", () => {
    assert.strictEqual(evaluate(entry(), seen("1.0.0")).state, "unobserved");
    const base = {
      baseline: { version: "1.0.0", observedAt: "2026-10-23" },
      track: "major" as const,
    };
    assert.strictEqual(evaluate(entry(base), seen("1.9.0")).state, "unchanged");
    const changed = evaluate(entry(base), seen("2.0.0"));
    assert.strictEqual(changed.state, "changed");
    assert.match(changed.detail, /1\.0\.0 → 2\.0\.0 since 2026-10-23/);
  });

  it("puts dead above everything and says when kit pins latest", () => {
    const r = evaluate(entry({ pinned: "latest" }), {
      version: "1.0.0",
      dead: ["gone"],
      notes: [],
    });
    assert.strictEqual(r.state, "dead");
    assert.match(r.detail, /unpinned/);
  });

  it("adds an entry's standing note to the detail", () => {
    const r = evaluate(entry({ note: "the user installs it" }), seen("1.0.0"));
    assert.match(r.detail, /now 1\.0\.0 — the user installs it/);
  });

  it("lists a declared not-watchable entry without asking for attention", () => {
    const r = evaluate(entry({ source: { kind: "none", reason: "private API" } }), null);
    assert.strictEqual(r.state, "not-watchable");
    assert.deepStrictEqual(needsAttention([r]), []);
    assert.match(renderReport([r], "2026-10-23"), /private API/);
  });

  it("escapes table syntax and drops control characters in report cells", () => {
    const r = evaluate(entry({ source: { kind: "none", reason: "a\\|b\nc" } }), null);
    assert.match(renderReport([r], "2026-10-23"), /a\\\\\\\|b c/);
  });
});

// The contract is only worth something if it matches the code it describes.
describe("contracts/upstream-watch.json", () => {
  const contract = JSON.parse(
    readFileSync(join(ROOT, "contracts", "upstream-watch.json"), "utf8"),
  ) as { entries: WatchEntry[] };
  const source = (file: string) => readFileSync(join(ROOT, file), "utf8");

  it("names an owner file that exists for every entry, with unique ids", () => {
    const ids = contract.entries.map((e) => e.id);
    assert.strictEqual(new Set(ids).size, ids.length);
    for (const e of contract.entries) assert.doesNotThrow(() => source(e.owner), e.owner);
  });

  // A pin the contract does not name drifts unwatched: semgrep sat in security.yml as
  // "not pinned" here while CI installed one exact version.
  it("names the version its owner file actually pins", () => {
    for (const e of contract.entries) {
      if (!e.pinned || e.pinned === "latest") continue;
      assert.ok(source(e.owner).includes(e.pinned), `${e.id} pins ${e.pinned} in ${e.owner}`);
    }
  });

  // Both publish on PyPI; the watch once listed them as having no feed (upstream-watch-2026-12-03).
  it("watches SkillSpector and Sentrux through their PyPI release feed", async () => {
    for (const [id, pkg] of [
      ["scanner/skillspector", "skillspector"],
      ["plugin-sentrux/result-format", "sentrux"],
    ]) {
      const e = contract.entries.find((x) => x.id === id);
      assert.ok(e, id);
      assert.deepStrictEqual(e?.source, { kind: "pypi", package: pkg }, id);
      const was = e.baseline?.version ?? "";
      assert.match(was, /^\d+\.\d+\.\d+$/, `${id} has a reviewed baseline`);
      const feed = (version: string) =>
        fake({ [`https://pypi.org/pypi/${pkg}/json`]: { info: { version } } });
      const same = evaluate(e, await observe(e.source, feed(was)));
      assert.strictEqual(same.state, "unchanged", id);
      const [major, minor] = was.split(".").map(Number);
      const next = evaluate(e, await observe(e.source, feed(`${major}.${minor + 1}.0`)));
      assert.strictEqual(next.state, "changed", id);
    }
    const skillspector = contract.entries.find((x) => x.id === "scanner/skillspector");
    assert.match(skillspector?.note ?? "", /neither pins nor installs/);
  });

  it("pins the API version the plugin actually sends", () => {
    for (const e of contract.entries) {
      if (e.source.kind !== "api-versions") continue;
      assert.ok(source(e.owner).includes(`"${e.source.pinned}"`), `${e.id} ↔ ${e.owner}`);
    }
  });
});

describe("contracts/upstream-watch.json openapi-paths rows", () => {
  const contract = JSON.parse(
    readFileSync(join(ROOT, "contracts", "upstream-watch.json"), "utf8"),
  ) as { entries: WatchEntry[] };
  const source = (file: string) => readFileSync(join(ROOT, file), "utf8");

  it("watches the Sentry plugin's REST paths, not a CLI it never runs", () => {
    const sentry = contract.entries.filter((x) => x.owner.includes("kit-plugin-sentry"));
    assert.deepStrictEqual(
      sentry.map((x) => [x.id, x.source.kind]),
      [["plugin-sentry/paths", "openapi-paths"]],
    );
    assert.doesNotMatch(source("packages/kit-plugin-sentry/src/mgmt-api.ts"), /sentry-cli/);
  });

  it("declares exactly the versioned paths the plugin calls", () => {
    for (const e of contract.entries) {
      if (e.source.kind !== "openapi-paths") continue;
      const code = source(e.owner);
      const base = e.source.base;
      const literal = base
        ? new RegExp(`${base.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&")}(/[^\`"'?\\s]+)`, "g")
        : /(\/v\d+\/[^`"'?\s]+)/g;
      const called = new Set(
        [...code.matchAll(literal)].map((m) =>
          normalizePath(m[1].replace(/\$\{client\.\w+\}.*$|\$\{sep\}.*$/, "")),
        ),
      );
      // A call built as `${issuePath(...)}events/` appends a segment to every path such a helper
      // returns, which all end in a parameter (Sentry's org-scoped and short issue forms).
      for (const [, segment] of code.matchAll(/\$\{\w+Path\([^)]*\)\}([a-z][a-z-]*)\//g)) {
        for (const p of [...called].filter((c) => c.endsWith("/{}"))) called.add(`${p}/${segment}`);
      }
      assert.ok(called.size > 0, `${e.id}: no calls found in ${e.owner}`);
      const declared = new Set(e.source.paths.map(normalizePath));
      assert.deepStrictEqual([...declared].sort(), [...called].sort(), e.id);
      for (const path of Object.keys(e.source.acknowledged ?? {})) {
        assert.ok(e.source.paths.includes(path), `${e.id}: acknowledged ${path} is not declared`);
      }
    }
  });
});

describe("github-file rows", () => {
  const url = "https://api.github.com/repos/o/r/contents/docs/hooks.md";
  const sha = "1234567890abcdef1234567890abcdef12345678";

  it("reports a file's blob id as a version that compares exactly", async () => {
    const o = await observe(
      { kind: "github-file", repo: "o/r", path: "docs/hooks.md" },
      fake({ [url]: { type: "file", sha } }),
    );
    assert.strictEqual(o.version, "blob-1234567890ab");
    const entry: WatchEntry = {
      id: "harness-x/hooks",
      owner: "f.ts",
      source: { kind: "github-file", repo: "o/r", path: "docs/hooks.md" },
      baseline: { version: "blob-1234567890ff", observedAt: "2026-12-03" },
    };
    // Both ids start with the same digits; a numeric compare would call them equal.
    assert.strictEqual(evaluate(entry, o).state, "changed");
    const same: WatchEntry = {
      ...entry,
      baseline: { version: o.version, observedAt: "2026-12-03" },
    };
    assert.strictEqual(evaluate(same, o).state, "unchanged");
  });

  it("reports a pinned file as changed while kit's copy is older, whatever the baseline says", async () => {
    const o = await observe(
      { kind: "github-file", repo: "o/r", path: "docs/hooks.md" },
      fake({ [url]: { type: "file", sha } }),
    );
    // kit keeps a copy of the file's data (the Node end-of-life table): accepting upstream's new
    // blob as the baseline must not hide that the copy is stale.
    const copy: WatchEntry = {
      id: "runtime/x",
      owner: "f.ts",
      pinned: "blob-1234567890ff",
      source: { kind: "github-file", repo: "o/r", path: "docs/hooks.md" },
      baseline: { version: o.version, observedAt: "2026-12-05" },
    };
    const stale = evaluate(copy, o);
    assert.strictEqual(stale.state, "changed");
    assert.match(stale.detail, /kit's copy is from blob-1234567890ff/);
    assert.strictEqual(evaluate({ ...copy, pinned: o.version }, o).state, "unchanged");
  });

  it("fails the lookup for a directory or a moved file, and refuses a path that climbs", async () => {
    const dir = { kind: "github-file" as const, repo: "o/r", path: "docs/hooks.md" };
    await assert.rejects(observe(dir, fake({ [url]: [{ type: "file", sha }] })), /no file at/);
    await assert.rejects(observe(dir, fake({})), /HTTP 404/);
    for (const path of ["../secrets", "docs/../../x", "/etc/passwd"]) {
      await assert.rejects(observe({ ...dir, path }, fake({})), /malformed name/);
    }
  });
});

// The harnesses kit writes a hook, plugin or config for (src/agent-config.ts,
// src/agent-gate-contracts.ts, src/agent-gate-installers.ts, src/opencode-gate.ts).
describe("contracts/upstream-watch.json — agent harnesses", () => {
  const contract = JSON.parse(
    readFileSync(join(ROOT, "contracts", "upstream-watch.json"), "utf8"),
  ) as { entries: WatchEntry[] };
  const harness = (slug: string) =>
    contract.entries.filter(
      (e) => e.id === `harness-${slug}` || e.id.startsWith(`harness-${slug}/`),
    );

  it("has a row for every harness kit wires, watchable or saying why not", () => {
    for (const slug of [
      "claude-code",
      "codex",
      "gemini-cli",
      "cursor",
      "opencode",
      "copilot-cli",
      "kiro",
      "factory-droid",
      "amazon-q",
      "augment",
      "antigravity",
      "cline",
    ]) {
      const rows = harness(slug);
      assert.ok(rows.length > 0, `no upstream-watch row for ${slug}`);
      for (const r of rows) {
        if (r.source.kind === "none") assert.ok(r.source.reason.length > 20, r.id);
      }
    }
  });

  it("watches the release feed and the hooks reference of the harnesses that publish them", () => {
    for (const slug of ["claude-code", "codex", "gemini-cli", "opencode", "copilot-cli", "cline"]) {
      const kinds = harness(slug).map((e) => e.source.kind);
      assert.ok(kinds.includes("npm"), `${slug} release feed`);
      assert.ok(kinds.includes("github-file"), `${slug} hooks reference or schema`);
    }
    for (const e of contract.entries.filter((x) => x.source.kind === "github-file")) {
      assert.match(e.baseline?.version ?? "", /^blob-[0-9a-f]{12}$/, `${e.id} baseline`);
    }
  });
});

// kit#1271 pinned trufflehog 3.100.0 at 13.4 days old: nobody ran triage's cooling rule on it. The
// report now names the version the rule accepts, so a bump copies it instead of computing it.
describe("the newest version outside the cooling period", () => {
  const NOW = Date.parse("2026-12-03T07:22:00Z");
  const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString();
  const cooling = { limit: 14, now: NOW };
  const pinned = (source: WatchEntry["source"]): WatchEntry => ({
    id: "scanner/x",
    owner: ".kit.toml",
    pinned: "3.100.0",
    source,
    baseline: { version: "3.100.1", observedAt: "2026-12-03" },
  });

  it("names 3.99.9 for the trufflehog shape, not the 13.4-day-old 3.100.0", async () => {
    const source = { kind: "github-release", repo: "trufflesecurity/trufflehog" } as const;
    const api = "https://api.github.com/repos/trufflesecurity/trufflehog";
    const o = await observe(
      source,
      fake({
        [api]: {},
        [`${api}/releases/latest`]: { tag_name: "v3.100.1" },
        [`${api}/releases?per_page=100`]: [
          { tag_name: "v3.100.1", published_at: ago(10) },
          { tag_name: "v3.100.0", published_at: ago(13.4) },
          { tag_name: "v3.100.0-rc1", published_at: ago(16), prerelease: true },
          { tag_name: "v3.99.9", published_at: ago(21) },
        ],
      }),
    );
    const r = evaluate(pinned(source), o, undefined, cooling);
    assert.deepStrictEqual(r.cooled, { limit: 14, version: "3.99.9" });
    assert.match(r.detail, /newest outside the 14-day cooling period: 3\.99\.9/);
    assert.match(renderReport([r], "2026-12-03"), /cooling period: 3\.99\.9/);
    const json = JSON.parse(renderJson([r], "2026-12-03")) as { results: WatchResult[] };
    assert.deepStrictEqual(json.results[0].cooled, { limit: 14, version: "3.99.9" });
  });

  it("reads npm's time map and PyPI's upload times, and says when nothing has cooled", async () => {
    const npm = { kind: "npm", package: "tool" } as const;
    const n = await observe(
      npm,
      fake({
        "https://registry.npmjs.org/tool": {
          "dist-tags": { latest: "3.100.1" },
          versions: { "3.99.9": {}, "3.100.0": {}, "3.100.1": {} },
          time: { created: ago(400), "3.99.9": ago(21), "3.100.0": ago(13.4), "3.100.1": ago(10) },
        },
      }),
    );
    assert.strictEqual(evaluate(pinned(npm), n, undefined, cooling).cooled?.version, "3.99.9");
    const pypi = { kind: "pypi", package: "tool" } as const;
    const files = (days: number) => [{ upload_time_iso_8601: ago(days) }];
    const p = await observe(
      pypi,
      fake({
        "https://pypi.org/pypi/tool/json": {
          info: { version: "3.100.1" },
          releases: { "3.99.9": files(21), "3.100.0": files(13.4), "3.100.1": files(10) },
        },
      }),
    );
    assert.strictEqual(evaluate(pinned(pypi), p, undefined, cooling).cooled?.version, "3.99.9");
    const young = evaluate(pinned(pypi), p, undefined, { limit: 30, now: NOW });
    assert.deepStrictEqual(young.cooled, { limit: 30, version: null });
    assert.match(young.detail, /no release outside the 30-day cooling period/);
    assert.strictEqual(evaluate(pinned(pypi), p).cooled, undefined);
  });
});

describe("renderContract", () => {
  it("is the committed contract's format, which keeps the file under 600 lines", () => {
    const text = readFileSync(join(ROOT, "contracts", "upstream-watch.json"), "utf8");
    assert.strictEqual(renderContract(JSON.parse(text)), text);
    assert.ok(text.split("\n").length <= 600);
    assert.strictEqual(
      renderContract({ a: { b: 1 }, c: [] }),
      '{\n  "a": { "b": 1 },\n  "c": []\n}\n',
    );
  });
});
