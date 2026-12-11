### Added

- **`kit posture [--json]` lists what this repository forbids today.** It is a read-only,
  deterministic export for a person signing off risk or compliance: `.kit.toml` (`[policy]`,
  `[air_gap]`, the `[supply_chain]` cooling period, `[governance]` access, approvals and agent
  limits), the signed profile's `[scope]` (egress, secrets, filesystem, keyless hosts), the kit
  gates each harness runs (Claude Code project and user settings, Codex with its trust state,
  GitHub Copilot CLI), and `.github/kit-protected-paths.json`. Each item carries its `source`,
  `file`, `key` and `in_force`; a gate Codex has not trusted, or a scope whose signature does not
  verify, is listed with `in_force: false` and the reason. No model, no network, no timestamp.
  Found in kit-research `reporecon-vs-kit`.
