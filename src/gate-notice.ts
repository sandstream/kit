/**
 * What `gate-bash` writes on stdout when it allows a command, per harness format.
 *
 * Most allows are silent. A script file kit could not read in full is allowed with a notice
 * (`install-gate-script-files`), and stderr does not carry it: "Claude never sees stderr from a hook
 * that exits 0" (code.claude.com/docs/en/hooks). So the notice goes where each harness reads one:
 *
 *   - Claude Code and Codex (no `--format`): `hookSpecificOutput.additionalContext`, which reaches the
 *     agent beside the tool result (the Claude Code hooks page; Codex `codex-rs/hooks/src/engine/
 *     output_parser.rs`). No `permissionDecision` is sent: `allow` would skip the person's prompt.
 *   - Antigravity: `reason` beside `decision: "allow"`, "the explanation shown to the agent or to you"
 *     (antigravity.google/docs/hooks).
 *   - Cursor: `agent_message` and `user_message`. Its docs promise them for a denied call and say
 *     nothing about an allowed one, so this may not be shown.
 *   - Gemini CLI: `systemMessage`, which the person sees and the agent does not.
 *   - Copilot CLI: nothing. Its only message field comes with a decision, and `allow` would skip the
 *     person's prompt.
 *   - Cline and the generated OpenCode plugin: nothing kit knows of.
 *
 * Antigravity needs a `decision` and Cursor a `permission` on every reply: Cursor with
 * `failClosed: true` blocks a call whose hook says nothing (cursor.com/docs/agent/hooks). Pure.
 */
export function allowReply(format: string, notice: string): object | null {
  const message = notice && `kit install-gate: ${notice}`;
  switch (format) {
    case "antigravity":
      return { decision: "allow", ...(message ? { reason: message } : {}) };
    case "cursor":
      return {
        permission: "allow",
        ...(message ? { agent_message: message, user_message: message } : {}),
      };
    case "gemini":
      return message ? { systemMessage: message } : null;
    case "": // Claude Code, Codex
      return message
        ? { hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: message } }
        : null;
    default:
      return null;
  }
}
