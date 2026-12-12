### Security

- The triage skill's scripts (`skills/triage/`, which `kit triage repo`, `skill` and `plugin` run) are now a protected path, like `src/triage.ts`. Before, an agent could change how a repository, skill or plugin is judged without the owner's review.
