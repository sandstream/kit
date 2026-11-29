/**
 * kit-research `trojanpony-fake-improved-skills-vs-kit` (D5, D6): a fork named `ponytail-improved`
 * scored 100/100 in `kit triage repo`, the same as its upstream, because `fork` and `parent` were
 * fetched and never read; `ponytail-improved` beside an installed `ponytail` got no finding in
 * `kit triage skill`. The GitHub API is a local stand-in served through `KIT_GITHUB_API`.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { rmTemp } from "./temp-cleanup.test-support.js";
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
const ago = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();
const base = { license: { spdx_id: "MIT" }, pushed_at: ago(3), archived: false, disabled: false };
const UPSTREAM = { full_name: "upstream/ponytail", stargazers_count: 4100 };
const REPOS: Record<string, object> = {
  "upstream/ponytail": {
    ...base,
    name: "ponytail",
    fork: false,
    stargazers_count: 4100,
    created_at: ago(400),
  },
  "fakeowner/ponytail-improved": {
    ...base,
    name: "ponytail-improved",
    owner: { login: "fakeowner" },
    fork: true,
    parent: UPSTREAM,
    source: UPSTREAM,
    stargazers_count: 567,
    created_at: ago(120),
  },
  "someone/ponytail": {
    ...base,
    name: "ponytail",
    owner: { login: "someone" },
    fork: true,
    parent: UPSTREAM,
    source: UPSTREAM,
    stargazers_count: 3,
    created_at: ago(400),
  },
  "boosted/ponytail": {
    ...base,
    name: "ponytail",
    owner: { login: "boosted" },
    fork: true,
    parent: UPSTREAM,
    stargazers_count: 9000,
    created_at: ago(400),
  },
  "other/notes-v2": {
    ...base,
    name: "notes-v2",
    fork: false,
    stargazers_count: 10,
    created_at: ago(400),
  },
};

const SKILL = (name: string) => `---\nname: ${name}\ndescription: d\n---\nBody.\n`;
type T = { after(fn: () => void): void; skip(m: string): void };

function scratch(t: T, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-copy-signals-"));
  t.after(() => rmTemp(root));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  return root;
}

describe("triage: forks and copied names", () => {
  let server: Server;
  let api = "";
  before(async () => {
    server = createServer((req, res) => {
      const repo = REPOS[(req.url ?? "").replace(/^\/repos\//, "")];
      res.writeHead(repo ? 200 : 404, { "content-type": "application/json" });
      res.end(JSON.stringify(repo ?? { message: "Not Found" }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address();
    if (addr === null || typeof addr === "string") throw new Error("no fixture port");
    api = `http://127.0.0.1:${addr.port}`;
  });
  after(() => new Promise<void>((r) => server.close(() => r())));

  /** triage.py with a scratch HOME (and USERPROFILE, which Python reads on Windows) as cwd. */
  async function run(t: T, args: string[], home: string): Promise<string | null> {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KIT_GITHUB_API: api,
      HOME: home,
      USERPROFILE: home,
    };
    delete env.GITHUB_TOKEN;
    delete env.GH_TOKEN;
    delete env.CODEX_HOME;
    try {
      return (
        await exec("python3", ["-I", TRIAGE_PY, ...args], { env, cwd: home, timeout: 30_000 })
      ).stdout;
    } catch (err) {
      if ((err as { code?: string }).code === "ENOENT") {
        t.skip("python3 not installed: the triage scanner is NOT verified in this run");
        return null;
      }
      throw err;
    }
  }

  it("names the parent of a fork, and marks a renamed young fork as worth a closer look", async (t) => {
    const home = scratch(t, {});
    const fork = await run(t, ["repo", "fakeowner/ponytail-improved"], home);
    if (fork === null) return;
    assert.match(fork, /WARNING: fork of upstream\/ponytail -- install from the parent/);
    assert.match(
      fork,
      /WARNING: fork worth a closer look: the fork's name `ponytail-improved` is its parent's `ponytail` plus `-improved`, the shape of copied 'improved' skills; forked by another owner 120 days ago/,
    );
    assert.match(fork, /^Health score: 76\/100$/m);
    const upstream = await run(t, ["repo", "upstream/ponytail"], home);
    assert.doesNotMatch(upstream!, /fork/);
    assert.match(upstream!, /^Health score: 100\/100$/m);
  });

  it("an old fork under its parent's name is one warning; more stars than the parent is two", async (t) => {
    const home = scratch(t, {});
    const plain = await run(t, ["repo", "someone/ponytail"], home);
    if (plain === null) return;
    assert.match(plain, /fork of upstream\/ponytail/);
    assert.doesNotMatch(plain, /closer look/);
    assert.match(plain, /^Health score: 88\/100$/m);
    const boosted = await run(t, ["repo", "boosted/ponytail"], home);
    assert.match(
      boosted!,
      /closer look: the fork has more stars \(9000\) than its parent \(4100\)/,
    );
  });

  it("warns on a repo named after an installed skill plus a copy suffix", async (t) => {
    const home = scratch(t, { ".claude/skills/notes/SKILL.md": SKILL("notes") });
    const out = await run(t, ["repo", "other/notes-v2"], home);
    if (out === null) return;
    assert.match(
      out,
      /repo `notes-v2` is the name of `notes` \(installed in ~\/\.claude\/skills\) plus `-v2`/,
    );
  });

  it("warns on a skill copied from an installed one, its own name, or a pack sibling", async (t) => {
    const home = scratch(t, {
      ".agents/skills/humanizer/SKILL.md": SKILL("humanizer"),
      ".codex/skills/pdf/SKILL.md": SKILL("pdf"),
      "t/humanizer-plus/SKILL.md": SKILL("humanizer-plus"),
      "t/ponytail-improved/SKILL.md": SKILL("ponytail"),
      "t/pack/skills/council/SKILL.md": SKILL("council"),
      "t/pack/skills/council-pro/SKILL.md": SKILL("council-pro"),
      "t/pdf-tools/SKILL.md": SKILL("pdf-tools"),
      "t/react-pro/SKILL.md": SKILL("react-pro"),
    });
    const t1 = await run(t, ["skill", join(home, "t", "humanizer-plus")], home);
    if (t1 === null) return;
    assert.match(
      t1,
      /skill `humanizer-plus` is the name of `humanizer` \(installed in ~\/\.agents\/skills\) plus `-plus`/,
    );
    const t2 = await run(t, ["skill", join(home, "t", "ponytail-improved")], home);
    assert.match(
      t2!,
      /skill `ponytail-improved` is the name of `ponytail` \(this skill's frontmatter name\) plus `-improved`/,
    );
    const t3 = await run(t, ["skill", join(home, "t", "pack")], home);
    assert.match(
      t3!,
      /skill `council-pro` is the name of `council` \(another skill in this pack\) plus `-pro`/,
    );
    for (const clean of ["pdf-tools", "react-pro"]) {
      const out = await run(t, ["skill", join(home, "t", clean)], home);
      assert.doesNotMatch(out!, /plus `-/, clean);
    }
  });
});
