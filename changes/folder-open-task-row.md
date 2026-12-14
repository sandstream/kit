### Added

- **`kit agent-audit` and `kit check` warn on a VS Code task that runs when the folder opens.** A `.vscode/tasks.json` task with `"runOptions": { "runOn": "folderOpen" }` had no row anywhere; the AI Hulud worm planted one running `node .github/setup.js` beside its agent hooks. The row names the task's label, its command and the repository file it runs (resolved like hook scripts), fails when the command or that file has a malware shape, and names a file over the 1 MB read limit as not read. `tasks.json` comments and trailing commas are read.
