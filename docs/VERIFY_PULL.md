# Verify a pull

```sh
kit security verify-pull [--base <ref>] [--head <ref>] [--json]
```

`verify-pull` compares `dependencies`, `devDependencies`, `optionalDependencies`, and `peerDependencies` in every tracked `package.json`, including nested files.
Manifest JSON can start with a UTF-8 byte order mark (BOM). Malformed JSON still fails inspection.
Git tree paths must use valid UTF-8. Invalid bytes produce `invalid-path-encoding` and incomplete coverage instead of replacement characters.
It reports added, removed, and changed specifications with their file, section, name, and before/after values.
It masks recognized credentials in report values and diagnostics.
`gitignoreRemovals` preserves each removed entry's sensitivity before redaction. Verdicts and text labels use this classification, not the redacted text.
Invalid refs, Git read failures, and malformed manifests produce `severity: "fail"` and exit code 1 in text and JSON modes.
The JSON report includes typed `errors`, `coverage`, `dependencyChanges`, and separate `removedFiles`.
Unknown file scope differs from a known empty range. Deleted files have no head content to scan.
Dependency additions and specification changes remain warnings with exit code 0. They do not block installation.
Complete coverage applies only to the stated inspection scope.
The audit does not assess package reputation or malware, resolve lockfile dependencies, or enforce quarantine and pending-install restrictions.
Without a usable `ORIG_HEAD`, the existing default remains `HEAD~1`. Use `--base` to select the exact pre-pull commit.

## Files the pulled agent files run

`agentFiles` names each added or changed file an agent or editor runs or obeys: hooks, MCP configs, `.vscode/tasks.json`, rules, instruction files, CI workflows, `.aider.conf.yml` and the rest of the list in `src/pull-agent-files.ts`.
`agentRuns` then names the repository file each of those starts, with its size and whether the same range added or changed it:
a hook's script, an MCP server's entry point, a `runOn: folderOpen` task's file, an interpreter command (`node`, `python`, `sh`, …) in a code span of an instruction file, an `alwaysApply: true` Cursor rule or an `always_on` Windsurf rule, and Aider's `lint-cmd` and `test-cmd`.
A file counts only when the head tree holds it. One file run from two or more agent or editor files gets its own warning line: the AI Hulud worm ran one `.github/setup.js` from every file it planted.
These are warnings with exit code 0. CI workflow steps, dev container commands and `.envrc` are named but not resolved to a file.
A changed file over 5 MB cannot be read for the secret scan, so a pull that adds one fails as an incomplete inspection.
