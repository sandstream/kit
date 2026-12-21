### Fixed

- **`gate-bash` refuses xAI Grok Build started with its approvals off.** `grok -p "…" --always-approve`, `grok --yolo` and `grok --dangerously-skip-permissions` (each from xAI's CLI reference, docs.grok.com/build/cli/reference) passed with exit 0; they now get the same refusal as `claude --dangerously-skip-permissions` or `cursor-agent --force`, read through the same carriers, and `kit gha-audit` flags a workflow step that runs them. `grok -p "…"` without those flags still passes.
