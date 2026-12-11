### Added

- **`kit agent-config` wires the install gate for GitHub Copilot CLI.** It writes
  `.github/hooks/kit-install-gate.json`: a `preToolUse` hook on the `bash` and `powershell` tools
  that runs `kit gate-bash --format copilot`. A deny is exit 2 plus
  `{"permissionDecision": "deny", "permissionDecisionReason": …}`. The file is written when
  `.github/hooks/` or `.github/copilot-instructions.md` exists. **A timeout fails open:** Copilot
  documents that hook timeouts are fail-open, even for `preToolUse`. kit sets `timeoutSec` to 120
  (Copilot's default is 30), and `agent-config` and `kit check`'s `enforcement gate liveness` row
  both state the limit.
