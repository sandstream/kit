### Added

- **`kit agent-audit` names the skills that `skills-lock.json` says came from a website** and not a
  repository, with the host. A warning (`src/agent-skill-lock.ts`). The user-level lock is not read.
- **`kit triage skill` warns when a skill documents starting an agent with its approvals off**, such as
  `claude --dangerously-skip-permissions`. One warning per file. A command split over lines is not seen.
- **`kit triage instructions` reads BMad's override files** (`_bmad/custom/*.toml`). BMad puts their text
  into the prompt, and an order to ignore earlier instructions there was not read.
- **The `crypto inventory` row lists TLS versions** set in code and nginx files, and warns when a setting
  allows less than TLS 1.2 (`src/tls-settings.ts`). A library's or proxy's default is not seen.

### Changed

- **The model in kit's review gate no longer sees the pull request's title and description.** It judges
  the code; the description is the part an author can use to talk to it.
