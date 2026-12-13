### Fixed

- **`kit triage skill` no longer reads a folder path that ends in `/` as a missing bundled file.**
  A detection playbook's SKILL.md showed a directory census, `templates/ (9)  templates/partials/
  (2)`, and triage warned "SKILL.md names templates/partials, which is not there", costing the
  skill 12 points of its health score; the bare `templates/` beside it was already not counted.
  Found in kit-research `visa-vulnerability-agentic-harness-vs-kit`.
