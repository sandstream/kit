/**
 * The weekly scanner bump (src/upstream-bump.ts) offline: planned from fixture watch results, applied
 * to fixture texts shaped like kit#1524 (semgrep) and kit#1526 (trufflehog), and to kit's own files,
 * whose every automatic row must take a bump the cooling test's cross-check accepts. No network.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, posix } from "node:path";
import { pathToFileURL } from "node:url";
import {
  applyBump,
  type Bump,
  NOT_AUTOMATIC,
  pinMismatches,
  pinTimes,
  planBumps,
  PROSE_FILES,
  renderFragment,
  renderSummary,
  rewriteText,
  TOML_FILES,
  tomlPins,
  workflowPins,
} from "./upstream-bump.js";
import type { WatchEntry, WatchResult } from "./upstream-watch.js";

const ROOT = join(import.meta.dirname, "..");
const NOW = Date.parse("2026-12-14T05:23:00Z");
const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString();

const row = (id: string, pinned: string, kind: "pypi" | "github-release" = "pypi"): WatchEntry => ({
  id,
  owner: ".kit.toml",
  pinned,
  track: "minor",
  source: kind === "pypi" ? { kind, package: id.slice(8) } : { kind, repo: `o/${id.slice(8)}` },
});

const result = (
  id: string,
  cooled: string | null,
  published: Record<string, string> = {},
): WatchResult => ({
  id,
  owner: ".kit.toml",
  state: "changed",
  detail: "",
  observed: { version: "9.9.9", dead: [], notes: [], published },
  cooled: { limit: 14, version: cooled },
});

const semgrep: Bump = {
  id: "scanner/semgrep",
  tool: "semgrep",
  from: "1.186.0",
  to: "1.187.0",
  publishedAt: "2026-11-24T21:39:35.181061Z",
  feed: "PyPI",
};

const trufflehog: Bump = {
  id: "scanner/trufflehog",
  tool: "trufflehog",
  from: "3.100.0",
  to: "3.100.1",
  publishedAt: "2026-11-23T22:10:00Z",
  feed: "GitHub release",
};

/** The pin sites kit#1524 and kit#1526 changed by hand, in their real shapes. */
const FIXTURE: Record<string, string> = {
  ".kit.toml": [
    "[tools]",
    '"aqua:aquasecurity/trivy" = "0.76.2"',
    '"aqua:trufflesecurity/trufflehog" = "3.100.0"',
    "# lizard 1.26.1 (2026-11-16: measured identical) -- not a pin",
    '"pipx:lizard" = "1.26.1"',
    "",
  ].join("\n"),
  "mise.toml": '[tools]\n"aqua:trufflesecurity/trufflehog" = "3.100.0"\nnode = "26"\n',
  ".github/workflows/security.yml": [
    "        run: |",
    "          pipx install guarddog==3.2.0",
    "          pipx install semgrep==1.186.0",
    "      - name: Install Semgrep",
    "        run: python3 -m pip install semgrep==1.186.0",
    "",
  ].join("\n"),
  "README.md":
    "filed once per repository. Semgrep 1.186.0, Trivy 0.76.2 and TruffleHog 3.100.0 are the pinned\n",
  "SECURITY-SCANNING.md": "The required CI job runs Semgrep 1.186.0; see the gate.\n",
  "docs/SEMGREP-GATE.md":
    "The required SAST job runs Semgrep 1.186.0 with packs.\n\nwith Semgrep\n1.186.0 on `PATH`, not 1.186.0.1.\n",
};

const ENTRIES = [
  row("scanner/semgrep", "1.186.0"),
  row("scanner/guarddog", "3.2.0"),
  row("scanner/trufflehog", "3.100.0", "github-release"),
  row("scanner/trivy", "0.76.2", "github-release"),
  row("scanner/lizard", "1.26.1"),
];

describe("planBumps", () => {
  it("moves a pin to a newer cooled version, with the feed's own publish time", () => {
    const at = ago(19);
    const { bumps, skipped } = planBumps(
      [row("scanner/semgrep", "1.186.0")],
      [result("scanner/semgrep", "1.187.0", { "1.187.0": at, "1.188.0": ago(5) })],
      14,
      NOW,
    );
    assert.deepEqual(bumps, [{ ...semgrep, publishedAt: at }]);
    assert.deepEqual(skipped, []);
  });

  it("leaves rows alone that have nothing newer, no pin, or are not scanners", () => {
    const entries = [
      row("scanner/a", "2.0.0"),
      row("scanner/b", "1.0.0"),
      { ...row("scanner/c", "1.0.0"), pinned: undefined },
      { ...row("scanner/d", "1.0.0"), pinned: "latest" },
      row("harness/e", "1.0.0"),
    ];
    const results = [
      result("scanner/a", "2.0.0", { "2.0.0": ago(30) }),
      result("scanner/b", null),
      result("scanner/c", "1.1.0", { "1.1.0": ago(30) }),
      result("scanner/d", "1.1.0", { "1.1.0": ago(30) }),
      result("harness/e", "1.1.0", { "1.1.0": ago(30) }),
    ];
    assert.deepEqual(planBumps(entries, results, 14, NOW), { bumps: [], skipped: [] });
  });

  it("skips, with the reason, what needs a person", () => {
    const entries = [
      row("scanner/trivy", "0.76.2", "github-release"),
      row("scanner/big", "1.9.0"),
      row("scanner/zero", "0.4.1"),
      row("scanner/notime", "1.0.0"),
      row("scanner/young", "1.0.0"),
      row("scanner/down", "1.0.0"),
    ];
    const results: WatchResult[] = [
      result("scanner/trivy", "0.77.0", { "0.77.0": ago(20) }),
      result("scanner/big", "2.0.0", { "2.0.0": ago(20) }),
      result("scanner/zero", "0.5.0", { "0.5.0": ago(20) }),
      result("scanner/notime", "1.1.0", {}),
      result("scanner/young", "1.1.0", { "1.1.0": ago(3) }),
      { id: "scanner/down", owner: "x", state: "lookup-failed", detail: "HTTP 401" },
    ];
    const { bumps, skipped } = planBumps(entries, results, 14, NOW);
    assert.deepEqual(bumps, []);
    assert.deepEqual(
      skipped.map((s) => s.id),
      entries.map((e) => e.id),
    );
    assert.match(skipped[0].reason, /0\.76\.2 → 0\.77\.0 needs a person: .*TRIVY_SHA256/);
    assert.match(skipped[1].reason, /major step/);
    assert.match(skipped[2].reason, /major step/, "0.4 → 0.5 is the breaking step of a 0.x line");
    assert.match(skipped[3].reason, /no publish time/);
    assert.match(skipped[4].reason, /no publish time outside the cooling period/);
    assert.match(skipped[5].reason, /lookup failed: HTTP 401/);
  });

  it("holds the rows a blind rewrite would break", () => {
    for (const id of ["scanner/trivy", "scanner/gitleaks-rules", "scanner/bumblebee"]) {
      assert.ok(NOT_AUTOMATIC.has(id), id);
    }
  });
});

describe("applyBump on kit#1524's and kit#1526's shapes", () => {
  it("moves semgrep in the workflow and the prose, and nothing else", () => {
    const out = applyBump(FIXTURE, ENTRIES, semgrep);
    assert.ok(!("error" in out), JSON.stringify(out));
    assert.deepEqual(out.changed.sort(), [
      ".github/workflows/security.yml",
      "README.md",
      "SECURITY-SCANNING.md",
      "docs/SEMGREP-GATE.md",
    ]);
    const workflow = out.files[".github/workflows/security.yml"];
    assert.match(workflow, /pipx install semgrep==1\.187\.0\n/);
    assert.match(workflow, /pip install semgrep==1\.187\.0\n/);
    assert.match(workflow, /guarddog==3\.2\.0/);
    assert.equal(
      out.files["docs/SEMGREP-GATE.md"],
      "The required SAST job runs Semgrep 1.187.0 with packs.\n\nwith Semgrep\n1.187.0 on `PATH`, not 1.186.0.1.\n",
    );
    assert.match(
      out.files["README.md"],
      /Semgrep 1\.187\.0, Trivy 0\.76\.2 and TruffleHog 3\.100\.0/,
    );
    assert.equal(out.entries.find((e) => e.id === "scanner/semgrep")?.pinned, "1.187.0");
    assert.equal(out.files[".kit.toml"], FIXTURE[".kit.toml"]);
  });

  it("moves trufflehog in both tool tables and the README", () => {
    const out = applyBump(FIXTURE, ENTRIES, trufflehog);
    assert.ok(!("error" in out), JSON.stringify(out));
    assert.deepEqual(out.changed.sort(), [".kit.toml", "README.md", "mise.toml"]);
    assert.match(out.files["mise.toml"], /"aqua:trufflesecurity\/trufflehog" = "3\.100\.1"/);
    assert.match(out.files[".kit.toml"], /"aqua:trufflesecurity\/trufflehog" = "3\.100\.1"/);
    assert.match(out.files[".kit.toml"], /"aqua:aquasecurity\/trivy" = "0\.76\.2"/);
    assert.match(out.files["README.md"], /TruffleHog 3\.100\.1 are the pinned/);
  });

  it("refuses, changing nothing, when a pin site would disagree or none is found", () => {
    const split = {
      ...FIXTURE,
      "mise.toml": '"aqua:trufflesecurity/trufflehog" = "3.99.0"\n',
    };
    const out = applyBump(split, ENTRIES, trufflehog);
    assert.ok("error" in out);
    assert.match(out.error, /mise\.toml pins trufflehog 3\.99\.0, the contract pins 3\.100\.1/);
    const none = applyBump(FIXTURE, ENTRIES, { ...trufflehog, from: "3.0.0" });
    assert.ok("error" in none);
    assert.match(none.error, /no pin site of trufflehog 3\.0\.0 found/);
  });

  it("does not rewrite a longer version that starts with the old one", () => {
    const file = ".github/workflows/x.yml";
    const text = "pip install semgrep==1.186.00\npip install semgrep==1.186.0.1\n";
    assert.equal(rewriteText(file, text, semgrep), text);
    const out = applyBump({ ...FIXTURE, [file]: text }, ENTRIES, semgrep);
    assert.ok("error" in out, "a pin site left behind refuses the whole bump");
    assert.match(out.error, /x\.yml pins semgrep 1\.186\.00, the contract pins 1\.187\.0/);
  });

  it("leaves a file of another kind untouched", () => {
    const text = '"aqua:trufflesecurity/trufflehog" = "3.100.0"\nTruffleHog 3.100.0\n';
    assert.equal(rewriteText("src/other.ts", text, trufflehog), text);
  });
});

describe("kit's own pin sites", () => {
  const read = (rel: string) => readFileSync(join(ROOT, ...rel.split("/")), "utf8");
  const workflows = readdirSync(join(ROOT, ".github", "workflows"))
    .filter((f) => /\.ya?ml$/.test(f))
    .map((f) => posix.join(".github", "workflows", f));
  const files = Object.fromEntries(
    [...TOML_FILES, ...workflows, ...PROSE_FILES].map((rel) => [rel, read(rel)]),
  );
  const { entries } = JSON.parse(read("contracts/upstream-watch.json")) as {
    entries: WatchEntry[];
  };

  it("take an automatic bump on every scanner row the bump does not hold back", () => {
    const automatic = entries.filter(
      (e) =>
        e.id.startsWith("scanner/") &&
        e.pinned &&
        e.pinned !== "latest" &&
        !NOT_AUTOMATIC.has(e.id) &&
        e.source.kind !== "none",
    );
    assert.ok(automatic.length >= 5, "the bump covers most scanner rows");
    for (const e of automatic) {
      const [x, y, z] = (e.pinned ?? "").split(".").map(Number);
      const tool = e.id.slice("scanner/".length);
      const bump = { id: e.id, tool, from: e.pinned ?? "", to: `${x}.${y}.${z + 1}` };
      const out = applyBump(files, entries, { ...bump, publishedAt: ago(20), feed: "x" });
      assert.ok(!("error" in out), `${e.id}: ${"error" in out ? out.error : ""}`);
      const sites = Object.entries(out.files).flatMap(([file, text]) =>
        TOML_FILES.includes(file)
          ? tomlPins(file, text)
          : file.startsWith(".github/")
            ? workflowPins(file, text)
            : [],
      );
      assert.deepEqual(pinMismatches(sites, out.entries), [], e.id);
    }
  });
});

describe("pinTimes", () => {
  it("records the new pin's time, drops the old key, and keeps a recorded time on a failed lookup", () => {
    const entries = [row("scanner/semgrep", "1.187.0"), row("scanner/guarddog", "3.2.0")];
    const recorded = {
      "scanner/semgrep@1.186.0": "2026-11-18T00:22:47Z",
      "scanner/guarddog@3.2.0": "2026-08-12T11:11:33Z",
    };
    const observed = (e: WatchEntry) =>
      e.id === "scanner/semgrep" ? "2026-11-24T21:39:35Z" : undefined;
    assert.deepEqual(pinTimes(entries, observed, recorded), {
      published: {
        "scanner/guarddog@3.2.0": "2026-08-12T11:11:33Z",
        "scanner/semgrep@1.187.0": "2026-11-24T21:39:35Z",
      },
      missing: [],
    });
    const blob = {
      ...row("x/file", "blob-abc"),
      source: { kind: "github-file", repo: "o/r", path: "p" },
    };
    const { missing } = pinTimes(
      [row("scanner/new", "1.0.0"), blob as WatchEntry],
      () => undefined,
      {},
    );
    assert.deepEqual(missing, ["scanner/new@1.0.0"]);
  });
});

describe("the run's text", () => {
  it("writes a changelog fragment the fragment checker accepts, under a valid name", async () => {
    const { parseFragment } = (await import(
      pathToFileURL(join(ROOT, "scripts", "changelog-fragments.mjs")).href
    )) as { parseFragment(name: string, text: string): Record<string, string> };
    const text = renderFragment([semgrep, trufflehog], 14, "2026-12-14");
    const sections = parseFragment("scanner-bumps-2026-12-14.md", text);
    assert.deepEqual(Object.keys(sections), ["Changed"]);
    assert.match(
      sections.Changed,
      /semgrep 1\.186\.0 → 1\.187\.0 \(PyPI, published 2026-11-24T21:39:35\.181061Z\)/,
    );
    assert.match(sections.Changed, /trufflehog 3\.100\.0 → 3\.100\.1 \(GitHub release/);
  });

  it("names every bump and every skipped row in the pull request text", () => {
    const body = renderSummary(
      [semgrep],
      [{ id: "scanner/trivy", reason: "checksum" }],
      14,
      "2026-12-14",
    );
    assert.match(body, /\| `scanner\/semgrep` \| 1\.186\.0 \| 1\.187\.0 \|/);
    assert.match(body, /- `scanner\/trivy`: checksum/);
    assert.match(body, /owner merges/);
    assert.doesNotMatch(renderSummary([semgrep], [], 14, "d"), /a person bumps these/);
  });
});
