/**
 * kit-research `language-as-harness-and-simbox-vs-kit`: `kit triage repo` warned only when GitHub's
 * `license.spdx_id` was null, so a repository under a custom non-commercial license
 * (`spdx_id: "NOASSERTION"`) got no finding, the same as MIT. The GitHub API is a local stand-in
 * served through `KIT_GITHUB_API`.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { execFile } from "node:child_process";
import { mkdtempSync } from "node:fs";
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
const repo = (license: object | null) => ({
  license,
  name: "r",
  fork: false,
  archived: false,
  disabled: false,
  stargazers_count: 50,
  pushed_at: ago(3),
  created_at: ago(400),
});
const REPOS: Record<string, object> = {
  "o/custom": repo({ key: "other", name: "Other", spdx_id: "NOASSERTION" }),
  "o/named": repo({ key: "acme-nc", name: "Acme Non-Commercial License", spdx_id: null }),
  "o/mit": repo({ key: "mit", name: "MIT License", spdx_id: "MIT" }),
  "o/none": repo(null),
};

let server: Server;
let api = "";
before(async () => {
  server = createServer((req, res) => {
    const body = REPOS[(req.url ?? "").replace(/^\/repos\//, "")];
    res.writeHead(body ? 200 : 404, { "content-type": "application/json" });
    res.end(JSON.stringify(body ?? { message: "Not Found" }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  if (addr === null || typeof addr === "string") throw new Error("no fixture port");
  api = `http://127.0.0.1:${addr.port}`;
});
after(() => new Promise<void>((r) => server.close(() => r())));

type T = { after(fn: () => void): void; skip(m: string): void };

async function triage(t: T, target: string): Promise<string | null> {
  const home = mkdtempSync(join(tmpdir(), "kit-repo-license-"));
  t.after(() => rmTemp(home));
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KIT_GITHUB_API: api,
    HOME: home,
    USERPROFILE: home,
  };
  delete env.GITHUB_TOKEN;
  delete env.GH_TOKEN;
  try {
    const args = ["-I", TRIAGE_PY, "repo", target];
    return (await exec("python3", args, { env, cwd: home, timeout: 30_000 })).stdout;
  } catch (err) {
    if ((err as { code?: string }).code === "ENOENT") {
      t.skip("python3 not installed: the triage scanner is NOT verified in this run");
      return null;
    }
    throw err;
  }
}

describe("triage repo: license", () => {
  it("warns on a license GitHub reports as NOASSERTION, naming it", async (t) => {
    const out = await triage(t, "o/custom");
    if (out === null) return;
    assert.match(
      out,
      /WARNING: custom or unrecognised license \(Other\): read its terms before use/,
    );
    assert.doesNotMatch(out, /no detected license/);
  });

  it("warns on a named license with no SPDX id", async (t) => {
    const out = await triage(t, "o/named");
    if (out === null) return;
    assert.match(out, /custom or unrecognised license \(Acme Non-Commercial License\)/);
  });

  it("gives MIT no license finding", async (t) => {
    const out = await triage(t, "o/mit");
    if (out === null) return;
    assert.doesNotMatch(out, /license \(|no detected license/);
    assert.match(out, /license: MIT/);
  });

  it("keeps the no-detected-license warning for a null license", async (t) => {
    const out = await triage(t, "o/none");
    if (out === null) return;
    assert.match(out, /WARNING: no detected license -- review terms before use/);
    assert.doesNotMatch(out, /custom or unrecognised/);
  });
});
