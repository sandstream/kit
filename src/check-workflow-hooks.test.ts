/**
 * The `workflow guard hooks` row. kit-research aidlc-workflows-vs-kit: a workflow's guard hook was
 * removed from the harness settings and kit reported nothing.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkAgentConfig } from "./check-agent-config.js";
import { checkWorkflowHooks } from "./check-workflow-hooks.js";
import { InvalidConfigError, loadConfig } from "./config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

type Ctx = { after(fn: () => void): void };

function project(t: Ctx, files: Record<string, unknown>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-workflow-"));
  t.after(() => rmTemp(root));
  for (const [rel, body] of Object.entries(files)) {
    const path = join(root, ...rel.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, typeof body === "string" ? body : JSON.stringify(body));
  }
  return root;
}

const hooks = (...commands: string[]) => ({
  hooks: { PreToolUse: [{ matcher: "*", hooks: commands.map((command) => ({ command })) }] },
});
const GUARD = 'bun "$CLAUDE_PROJECT_DIR/.claude/tools/flow.ts" engine hook guard-tool-call';
const KIT = "kit gate-bash";
const FLOW = { name: "flow", hooks: ["guard-tool-call"] };

describe("workflow guard hooks row", () => {
  it("reads [workflow] in kit check, and fails when the guard is gone", async (t) => {
    const toml = '[workflow]\nname = "flow"\nhooks = ["guard-tool-call"]\n';
    const row = async (settings: unknown) => {
      const root = project(t, { ".kit.toml": toml, ".claude/settings.json": settings });
      const rows = await checkAgentConfig(root, project(t, {}), {});
      return rows.find((r) => r.name === "workflow guard hooks");
    };
    assert.equal((await row(hooks(KIT, GUARD)))?.status, "pass");
    const gone = await row(hooks(KIT));
    assert.equal(gone?.status, "fail");
    assert.match(gone!.detail!, /flow: no project hook file runs guard-tool-call/);
  });

  it("skips a project that declares no workflow", async (t) => {
    assert.equal((await checkWorkflowHooks(project(t, {}))).status, "skip");
  });

  it("matches a hook's whole name, never a part of another one", async (t) => {
    const root = project(t, {
      ".claude/settings.json": hooks("node old-guard.ts", "node hooks/guard.ts.bak"),
    });
    assert.equal(
      (await checkWorkflowHooks(root, { name: "f", hooks: ["guard.ts"] })).status,
      "fail",
    );
    assert.equal(
      (await checkWorkflowHooks(root, { name: "f", hooks: ["old-guard.ts"] })).status,
      "pass",
    );
  });

  it("does not count text outside the hooks", async (t) => {
    const root = project(t, {
      ".claude/settings.json": { ...hooks(KIT), statusLine: { command: "guard-tool-call" } },
    });
    assert.equal((await checkWorkflowHooks(root, FLOW)).status, "fail");
  });
});

describe("workflow guard hooks per harness", () => {
  it("asks every named harness for every hook", async (t) => {
    const root = project(t, {
      ".claude/settings.json": hooks(GUARD),
      ".codex/hooks.json": hooks(KIT),
    });
    assert.equal((await checkWorkflowHooks(root, FLOW)).status, "pass");
    const both = await checkWorkflowHooks(root, { ...FLOW, harnesses: ["Claude Code", "Codex"] });
    assert.equal(both.status, "fail");
    assert.match(both.detail!, /Codex does not run guard-tool-call \(\.codex\/hooks\.json\)/);
    assert.doesNotMatch(both.detail!, /Claude Code/);
    const unknown = await checkWorkflowHooks(root, { ...FLOW, harnesses: ["claude"] });
    assert.equal(unknown.status, "fail");
    assert.match(unknown.detail!, /claude: kit reads no project hook file for it \(Claude Code, /);
  });

  it("reads Copilot's folder, its bash key and separate args", async (t) => {
    const root = project(t, {
      ".github/hooks/flow.json": {
        hooks: { preToolUse: [{ bash: "node", args: ["guard-tool-call"] }] },
      },
    });
    const row = await checkWorkflowHooks(root, { ...FLOW, harnesses: ["GitHub Copilot"] });
    assert.equal(row.status, "pass");
  });

  it("fails when the hooks are switched off or the file is not JSON", async (t) => {
    const off = project(t, {
      ".claude/settings.json": hooks(GUARD),
      ".claude/settings.local.json": { disableAllHooks: true },
    });
    const row = await checkWorkflowHooks(off, FLOW);
    assert.equal(row.status, "fail");
    assert.match(row.detail!, /settings\.local\.json sets disableAllHooks/);
    const broken = project(t, { ".claude/settings.json": `${JSON.stringify(hooks(GUARD))}}` });
    assert.match((await checkWorkflowHooks(broken, FLOW)).detail!, /could not be read as JSON/);
  });

  it("refuses a [workflow] that would watch nothing", async (t) => {
    for (const body of [
      'name = "f"\nhooks = []',
      'name = "f"',
      'hooks = ["a"]',
      'name = "f"\nhooks = [" "]',
      'name = "f"\nhooks = ["a"]\nharness = ["Codex"]',
    ]) {
      const root = project(t, { ".kit.toml": `[workflow]\n${body}\n` });
      await assert.rejects(loadConfig(join(root, ".kit.toml")), InvalidConfigError, body);
    }
  });
});
