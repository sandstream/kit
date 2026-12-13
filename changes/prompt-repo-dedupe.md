### Fixed

- **`kit triage prompt` lists a repository source once, however many commands add it.** An
  install prompt that lists a skills package, then installs it for one agent and for every agent,
  printed the same `repo` line and the same next step three times. Sources are now kept once per
  installer, as URLs already were. Found by kit-research `archify-vs-kit`.
