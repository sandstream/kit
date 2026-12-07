### Fixed

- **`kit triage skill` no longer reads a JavaScript comment, or prose after a runner, as an unpinned package.** A doc comment that named `npx skills add` and a log line that said "through uvx (pinned, nothing installed)" gave two unpinned-runner warnings on a published skill, and its health score fell from 88 to 64. A comment line in a `.js`, `.mjs`, `.cjs` or `.ts` file is now skipped by that rule, and a package name must start with a word character, `@` or a path. Found while researching the CybeDefend skill.
