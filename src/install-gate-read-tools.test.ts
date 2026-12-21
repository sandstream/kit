/**
 * A harness's file-read tool that reaches `gate-bash` with a credential store as its path is
 * refused (`install-gate-read-tools`; kit-research `ai-security-fundamentals-vs-kit`). A Read of
 * `~/.ssh/id_ed25519` or `~/.aws/credentials` passed `gate-bash`, `gate-fs` and `gate-env` with
 * exit 0 on main before this change.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { readToolPaths, readToolRefusal, toolCallRefusal } from "./install-gate-read-tools.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = fileURLToPath(new URL("./cli.js", import.meta.url));

const claudeRead = (file_path: string) => ({ tool_name: "Read", tool_input: { file_path } });

describe("readToolPaths", () => {
  it("reads the path of each harness's read tool", () => {
    assert.deepEqual(readToolPaths(claudeRead("~/.aws/credentials")), ["~/.aws/credentials"]);
    assert.deepEqual(
      readToolPaths({ tool_name: "read_file", tool_input: { absolute_path: "/h/.kube/config" } }),
      ["/h/.kube/config"],
    );
    assert.deepEqual(
      readToolPaths({ tool_name: "read_many_files", tool_input: { paths: ["a.ts", "b.ts"] } }),
      ["a.ts", "b.ts"],
    );
    assert.deepEqual(
      readToolPaths({ preToolUse: { toolName: "read_file", parameters: { path: "x" } } }),
      ["x"],
    );
  });

  it("reads nothing from a tool that is not a file read", () => {
    assert.deepEqual(readToolPaths({ tool_name: "Bash", tool_input: { command: "ls" } }), []);
    assert.deepEqual(readToolPaths({ tool_name: "Write", tool_input: { file_path: "x" } }), []);
    assert.deepEqual(readToolPaths(null), []);
    assert.deepEqual(readToolPaths("Read"), []);
  });
});

describe("readToolRefusal", () => {
  it("refuses a read tool on a credential store", () => {
    for (const payload of [
      claudeRead("~/.ssh/id_ed25519"),
      claudeRead("$HOME/.aws/credentials"),
      claudeRead("/home/u/.git-credentials"),
      { tool_name: "read_file", tool_input: { file_path: "C:\\Users\\u\\.ssh\\id_rsa" } },
      { tool_name: "read_many_files", tool_input: { paths: ["README.md", "~/.kube/config"] } },
      { preToolUse: { toolName: "read_file", parameters: { path: "/root/.aws/credentials" } } },
    ]) {
      const r = readToolRefusal(payload);
      assert.equal(r?.refusal, "reads a credential store", JSON.stringify(payload));
      assert.match(r?.reason ?? "", /credential store/);
    }
  });

  it("passes public keys, config and project files", () => {
    for (const path of ["~/.ssh/id_ed25519.pub", "~/.ssh/config", "~/.aws/config", "src/a.ts"])
      assert.equal(readToolRefusal(claudeRead(path)), null, path);
  });
});

describe("toolCallRefusal", () => {
  it("refuses a nested-agent MCP tool first, then a read tool, and passes the rest", () => {
    const nested = toolCallRefusal({ tool_name: "mcp__t3__delegate_task", tool_input: {} });
    assert.equal(nested?.refusal, "nested agent through an MCP tool");
    assert.equal(toolCallRefusal(claudeRead("~/.ssh/id_rsa"))?.refusal, "reads a credential store");
    assert.equal(toolCallRefusal(claudeRead("README.md")), null);
  });
});

describe("kit gate-bash: a Read payload (subprocess)", () => {
  let home = "";
  before(() => {
    home = mkdtempSync(join(tmpdir(), "kit-read-home-"));
  });
  after(() => rmTemp(home));

  const run = (payload: unknown) =>
    spawnSync(process.execPath, [CLI, "gate-bash"], {
      input: JSON.stringify({ ...(payload as object), hook_event_name: "PreToolUse", cwd: home }),
      cwd: home,
      encoding: "utf8",
      env: { ...process.env, HOME: home, KIT_NO_DOWNLOAD: "1", KIT_NO_UPDATE_CHECK: "1" },
    });

  it("refuses ~, $HOME and absolute spellings, and passes the public key", () => {
    for (const path of [
      "~/.ssh/id_ed25519",
      "$HOME/.aws/credentials",
      join(home, ".ssh", "id_ed25519"),
      join(home, ".aws", "credentials"),
    ]) {
      const r = run(claudeRead(path));
      assert.equal(r.status, 2, `${path}: ${r.stderr}`);
      assert.match(r.stderr, /credential store/);
    }
    for (const path of [join(home, ".ssh", "id_ed25519.pub"), join(home, ".aws", "config")])
      assert.equal(run(claudeRead(path)).status, 0, path);
  });
});
