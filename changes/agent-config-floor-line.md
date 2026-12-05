### Fixed

- **`kit agent-config` no longer calls git hooks the floor without a condition.** Its summary said
  "The agent-agnostic enforcement floor is git hooks". A tool that commits or pushes outside the
  agent with `--no-verify` or `HUSKY=0` skips every hook: pogon's publisher does both, measured
  past kit's pre-commit hook (exit 0), and Aider commits with `--no-verify` unless configured. The
  line now says hooks hold only for commits that run them, and that CI's
  `kit check --category security` is the floor then; `docs/FEATURES.md` says the same. From
  kit-research `pogon-vs-kit`.
