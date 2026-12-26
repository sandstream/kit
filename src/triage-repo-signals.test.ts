import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { TRIAGE_SCRIPTS } from "./triage.js";

const SCRIPT_DIR = resolve(process.cwd(), "skills", "triage", "scripts");

function runRepoSignalsHarness(payload: Record<string, unknown>): {
  criticals: string[];
  warnings: string[];
  infos: string[];
  notchecked: [string, string][];
} {
  const py = `
import importlib.util, json, sys, urllib.error
spec = importlib.util.spec_from_file_location("repo_signals", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cfg = json.loads(sys.argv[2])
class Rep:
    def __init__(self):
        self.criticals, self.warnings, self.infos, self.notchecked_list = [], [], [], []
    def critical(self, m): self.criticals.append(m)
    def warn(self, m): self.warnings.append(m)
    def info(self, m): self.infos.append(m)
    def notchecked(self, k, why, transient=False): self.notchecked_list.append([k, why])
def fake_get_json(url, headers=None):
    key = "advisories" if "security-advisories" in url else "releases" if "releases" in url else "gomod"
    val = cfg.get(key, {"http": 404})
    if isinstance(val, dict) and "http" in val:
        raise urllib.error.HTTPError(url, val["http"], "err", {}, None)
    return val, {}
rep = Rep()
mod.judge_repo_security(rep, "https://api.github.com", "org/pkg", {}, fake_get_json, lambda s: 12 if s else None)
print(json.dumps({"criticals": rep.criticals, "warnings": rep.warnings, "infos": rep.infos, "notchecked": rep.notchecked_list}))
`;
  const out = execFileSync(
    "python3",
    ["-c", py, resolve(SCRIPT_DIR, "repo_signals.py"), JSON.stringify(payload)],
    {
      encoding: "utf-8",
    },
  );
  return JSON.parse(out);
}

describe("triage repo_signals sibling script", () => {
  it("is registered in TRIAGE_SCRIPTS for byte verification", () => {
    assert.ok(TRIAGE_SCRIPTS.includes("scripts/repo_signals.py"));
  });

  it("flags critical published advisories and notes missing stable releases", () => {
    const res = runRepoSignalsHarness({
      advisories: [{ ghsa_id: "GHSA-1111-2222-3333", severity: "critical", state: "published" }],
      releases: [{ tag_name: "v0.1.0-alpha.1", draft: false, prerelease: true }],
    });
    assert.equal(res.criticals.length, 1);
    assert.match(res.criticals[0], /GHSA-1111-2222-3333/);
    assert.ok(res.infos.some((m) => /no stable GitHub release/.test(m)));
  });

  it("reports clean advisories, latest stable release, and honest notchecked on HTTP errors", () => {
    const clean = runRepoSignalsHarness({
      advisories: [],
      releases: [
        {
          tag_name: "v2.4.0",
          draft: false,
          prerelease: false,
          published_at: "2026-12-01T00:00:00Z",
        },
      ],
    });
    assert.deepEqual(clean.criticals, []);
    assert.deepEqual(clean.warnings, []);
    assert.ok(clean.infos.some((m) => /latest stable release: v2\.4\.0 \(12d ago\)/.test(m)));

    const err = runRepoSignalsHarness({ advisories: { http: 403 }, releases: { http: 500 } });
    assert.equal(err.notchecked.length, 2);
    assert.equal(err.notchecked[0][0], "repo-advisories");
    assert.equal(err.notchecked[1][0], "repo-releases");
  });

  it("says when go.mod names another project than the one triaged", () => {
    const infos = (module: string) => {
      const content = Buffer.from(`module ${module}\n\ngo 1.24\n`).toString("base64");
      return runRepoSignalsHarness({ advisories: [], releases: [], gomod: { content } }).infos;
    };
    const names = (module: string) => infos(module).some((m) => /names another project/.test(m));
    assert.equal(names("github.com/someone/else/v2"), true);
    assert.equal(names("github.com/Org/pkg/v2"), false);
    assert.equal(names("example.com/vanity"), false);
  });
});
