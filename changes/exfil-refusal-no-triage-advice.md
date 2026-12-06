### Fixed

- **`gate-bash` no longer tells you to triage a package when it refuses secrets leaving the
  machine.** Sending an env file as request data (`curl -d @.env …`), reaching the cloud metadata
  service, and writing an env file through the shell each ended with "Triage it first:
  `kit triage …`", which has nothing to triage there. The advice filter in
  `src/commands/gate.ts` now recognises these reasons; install refusals keep the advice.
