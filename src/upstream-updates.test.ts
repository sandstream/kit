import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { describeUpdates } from "./commands/upstream.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import {
  buildUpdatesReport,
  dependabotEcosystems,
  ecosystemCover,
  parseUpdatePrs,
} from "./upstream-updates.js";

function project(t: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-updates-"));
  t.after(() => rmTemp(root));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const DEPENDABOT = `version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    # package-ecosystem: "pip"
    allow:
      - dependency-type: "development"
    groups:
      dev:
        dependency-type: "development"
  - directory: "/"
    package-ecosystem: github-actions
`;
const pr = (number: number, login: string, title: string) => ({
  ...{ number, title, user: { login } },
  ...{ created_at: "2026-12-28T05:28:44Z", html_url: `https://github.com/o/r/pull/${number}` },
});
const allowed = { allowed: true };

describe("who updates the packages", () => {
  it("reads a Dependabot config: the kinds, a comment, and an entry for development packages", () => {
    assert.deepEqual(
      [...dependabotEcosystems(DEPENDABOT)],
      [
        ["npm", { developmentOnly: true }],
        ["github-actions", { developmentOnly: false }],
      ],
    );
    const both = DEPENDABOT.replace(
      '- dependency-type: "development"',
      '- dependency-type: "development"\n      - dependency-name: "left-pad"',
    );
    assert.equal(dependabotEcosystems(both).get("npm")?.developmentOnly, false);
  });

  it("names the package files that nobody watches", (t) => {
    const files = { "package.json": "{}", "requirements.txt": "", ".github/workflows/ci.yml": "" };
    const root = project(t, { ...files, ".github/dependabot.yml": DEPENDABOT });
    const by = Object.fromEntries(ecosystemCover(root).map((e) => [e.id, e.by]));
    assert.deepEqual(by, { npm: "Dependabot", pip: null, "github-actions": "Dependabot" });
    const renovate = project(t, { ...files, "renovate.json": "{}" });
    assert.ok(ecosystemCover(renovate).every((e) => e.by === "Renovate"));
  });
});

describe("open update pull requests", () => {
  it("keeps the bots' own and cleans the title", () => {
    const esc = String.fromCharCode(27);
    const got = parseUpdatePrs([
      pr(1, "dependabot[bot]", `bump x${esc}[2J`),
      pr(2, "someone", "bump y"),
      pr(3, "renovate[bot]", "update z"),
    ]);
    assert.deepEqual(
      got.map((p) => [p.number, p.by]),
      [
        [1, "Dependabot"],
        [3, "Renovate"],
      ],
    );
    assert.ok(!got[0]!.title.includes(esc));
  });

  it("asks GitHub about origin and shows the answer", async (t) => {
    const root = project(t, { "package.json": "{}", ".github/dependabot.yml": DEPENDABOT });
    const asked: string[] = [];
    const run = async (command: string, args: string[]) => {
      if (command === "git") return "git@github.com:acme/app.git\n";
      asked.push(args.join(" "));
      return JSON.stringify([pr(7, "dependabot[bot]", "bump the npm-dev group")]);
    };
    const report = await buildUpdatesReport(root, { run, posture: allowed });
    assert.deepEqual(asked, ["api repos/acme/app/pulls?state=open&per_page=100"]);
    const text = describeUpdates(report).join("\n");
    assert.match(text, /npm.*Dependabot, development packages only/);
    assert.match(text, /#7 bump the npm-dev group.*open since 2026-12-28/);
  });

  it("says not read, never none, when it could not ask", async (t) => {
    const root = project(t, { "package.json": "{}" });
    const remote = (url: string) => async (command: string) => {
      if (command === "git") return url;
      throw new Error("HTTP 401");
    };
    const reasons = [
      await buildUpdatesReport(root, { run: remote("https://gitlab.com/a/b"), posture: allowed }),
      await buildUpdatesReport(root, { run: remote("https://github.com/a/b"), posture: allowed }),
      await buildUpdatesReport(root, { posture: { allowed: false, reason: "air gap" } }),
    ];
    assert.ok(reasons.every((r) => r.open === null));
    assert.deepEqual(
      reasons.map((r) => /not a github|gh auth|air gap/.exec(r.reason ?? "")?.[0]),
      ["not a github", "gh auth", "air gap"],
    );
    const text = describeUpdates(reasons[2]!).join("\n");
    assert.match(text, /not read \(air gap\)/);
    assert.match(text, /nobody/);
    assert.doesNotMatch(text, /no open update/);
  });
});
