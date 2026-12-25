### Added

- `kit triage instructions <folder>` reads the passages of a README that are addressed to an AI agent ("AI agents: …", "If you are an LLM, …"), in the folder itself, `.github/` and `docs/`. An attack line written to the agent there gave no finding before. Install lines written for people are still left out.
- Two heuristic rules in `kit triage instructions`, warnings that never fail: `repo-to-other-host` (add a git remote with a literal URL, or push to one; `origin`, `upstream` and placeholder addresses are left out) and `any-password` ("the server accepts any password").
