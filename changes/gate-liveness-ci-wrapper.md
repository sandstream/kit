### Fixed

- Skip `enforcement gate liveness` on non-agent CI runners when committed hooks reference `$HOME/.kit/bin/kit` and gates were never installed on the runner, while still failing for agent sessions in CI, local checkouts, and hardcoded user paths.
