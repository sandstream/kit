/**
 * kit-research `elastic-agentic-offensive-frameworks-telemetry-vs-kit` O2: `Bash(docker:*)`,
 * `Bash(docker exec:*)`, `Bash(docker run:*)` and Codex `prefix_rule(pattern=["docker"])` were
 * labelled narrow. With the daemon reachable, `docker run` starts any image with any command and
 * can mount `/`, which is wider than `Bash(bash:*)`.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { runRuleLedger } from "./agent-rule-ledger.js";
import { grantClass, legsOf } from "./agent-trifecta.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ALL = "all three legs";

const WIDE = [
  "Bash(docker:*)",
  "Bash(docker *)",
  "Bash(docker exec:*)",
  "Bash(docker run:*)",
  "Bash(docker run --rm alpine *)",
  "Bash(docker compose exec:*)",
  "Bash(docker compose:*)",
  "Bash(docker container run:*)",
  "Bash(podman:*)",
  "Bash(podman exec:*)",
  "Bash(nerdctl run:*)",
  "Bash(kubectl exec:*)",
  "Bash(kubectl run:*)",
  "Bash(kubectl:*)",
];

const NARROW = [
  "Bash(docker ps:*)",
  "Bash(docker logs:*)",
  "Bash(docker compose ps:*)",
  "Bash(docker exec w ls)",
  "Bash(kubectl get:*)",
  "Bash(kubectl logs:*)",
];

describe("trifecta: container CLIs that run code the agent chooses", () => {
  for (const grant of WIDE) {
    it(`${grant} holds all three legs`, () => {
      assert.equal(grantClass([grant]), ALL);
    });
  }
  for (const grant of NARROW) {
    it(`${grant} stays narrow`, () => {
      assert.equal(grantClass([grant]), "narrow");
    });
  }
  it("a container wildcard and nothing else is a lethal trifecta", () => {
    const legs = legsOf(["Bash(docker exec:*)"]);
    assert.deepEqual(
      [legs.vector, legs.payload, legs.egress].map((l) => l.length),
      [1, 1, 1],
    );
  });
});

function scratch(t: { after(fn: () => void): void }, files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "kit-trifecta-containers-"));
  t.after(() => rmTemp(dir));
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(dir, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, body);
  }
  const home = join(dir, "home");
  const root = join(dir, "proj");
  mkdirSync(home, { recursive: true });
  mkdirSync(root, { recursive: true });
  return { home, root, managed: join(dir, "managed") };
}

const perms = (p: Record<string, string[]>) => JSON.stringify({ permissions: p });

describe("trifecta: the rule ledger classes container rules in every harness it reads", () => {
  it("Claude Code, Codex, Cursor CLI and Gemini CLI", (t) => {
    const s = scratch(t, {
      "proj/.claude/settings.json": perms({
        allow: ["Bash(docker:*)", "Bash(docker exec:*)", "Bash(docker ps:*)"],
      }),
      "proj/.codex/rules/default.rules":
        'prefix_rule(pattern=["docker"], decision="allow")\n' +
        'prefix_rule(pattern=["docker", "exec"], decision="allow")\n' +
        'prefix_rule(pattern=["kubectl", "exec"], decision="allow")\n',
      "proj/.cursor/cli.json": perms({ allow: ["Shell(podman)", "Shell(docker ps)"] }),
      "proj/.gemini/settings.json": JSON.stringify({
        tools: { allowed: ["run_shell_command(nerdctl)"] },
      }),
    });
    const l = runRuleLedger(
      s.root,
      s.home,
      {},
      { record: false, today: "2026-12-04", managedDirs: [s.managed] },
    );
    const got = l.rows.map((r) => [r.harness, r.rule, r.class]);
    assert.deepEqual(got, [
      ["Claude Code", "Bash(docker:*)", ALL],
      ["Claude Code", "Bash(docker exec:*)", ALL],
      ["Claude Code", "Bash(docker ps:*)", "narrow"],
      ["Codex", "prefix_rule: docker", `${ALL}, unsandboxed`],
      ["Codex", "prefix_rule: docker exec", `${ALL}, unsandboxed`],
      ["Codex", "prefix_rule: kubectl exec", `${ALL}, unsandboxed`],
      ["Cursor CLI", "Shell(podman)", ALL],
      ["Cursor CLI", "Shell(docker ps)", "narrow"],
      ["Gemini CLI", "run_shell_command(nerdctl)", ALL],
    ]);
  });
});
