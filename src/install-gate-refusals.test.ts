import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { explainUnverifiable } from "./install-gate-refusals.js";
import { withNextStep } from "./install-gate-next-step.js";

/** The refusal as gate-bash prints it on one line: the reason, then its class's next step. */
function said(tokens: readonly string[]): string {
  const found = explainUnverifiable(tokens);
  return found ? withNextStep(found.reason, found.refusal, ". ") : "";
}

describe("install-gate refusal wording", () => {
  it("names a wrapper option the gate cannot read and says what to do", () => {
    assert.equal(explainUnverifiable(["wrapper-option:-S"])?.refusal, "wrapper option");
    assert.match(
      said(["wrapper-option:-S"]),
      /^UNVERIFIED COMMAND: wrapper-option:-S\. .*Use explicit command arguments/,
    );
  });

  it("names a source configuration and does not suggest triage as the fix", () => {
    const text = said(["alt-registry:--config"]);
    assert.match(text, /^UNVERIFIED SOURCE: alt-registry:--config\. /);
    assert.match(text, /Remove the source configuration/);
    assert.match(text, /Package triage does not verify the unread configuration/);
  });

  it("explains command substitution as the hazard", () => {
    assert.match(said(["indirect-bin:$(x)"]), /COMMAND SUBSTITUTION/);
    assert.match(said(["indirect-bin:`x`"]), /backticks substitute inside double quotes/);
  });

  it("does not ask for the launch command of a remote MCP server, which has none", () => {
    for (const token of ["claude-mcp-add:<remote>", "codex-mcp-add:<remote>"]) {
      assert.equal(explainUnverifiable([token])?.refusal, "remote MCP server");
      const text = said([token]);
      assert.match(text, /^REMOTE MCP SERVER: \w+-mcp-add:<remote>\. It runs on another machine/);
      assert.match(text, /kit refuses the add here \(fail-closed\): have a person run it\./);
      assert.doesNotMatch(text, /launch command at every start|Give the command after `--`/);
    }
  });

  it("still asks for the launch command of an add that has none it can read", () => {
    assert.equal(explainUnverifiable(["claude-mcp-add:<none>"])?.refusal, "unreadable MCP server");
    assert.match(said(["claude-mcp-add:<none>"]), /Give the command after `--`/);
  });

  it("has nothing to say about an ordinary token", () => {
    assert.equal(explainUnverifiable(["zzz"]), null);
  });
});
