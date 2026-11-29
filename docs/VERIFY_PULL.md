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

## Inspect npm lockfile drift

```sh
kit security verify-pull --lockfile-drift --base <pre-pull-ref> [--head <ref>] [--lock-root <directory>] [--json]
```

This mode compares npm lock graphs from two committed Git trees. It requires an explicit base and uses `HEAD` when you omit `--head`.
Use `--lock-root` for a project directory relative to the repository root. Scope includes the npm workspaces declared by that root.
Kit infers the intended direct dependency or top-level npm override from a single changed declaration. For a lock-only change, supply `--intent <package>`.
Use `--intent-kind override` for a root override or `--intent-owner <workspace-directory>` for a direct dependency from a named workspace.

Kit observes supported npm install declarations in committed GitHub Actions workflows and the project `.npmrc`.
The JSON report includes each observed install source and its line, the declared settings, and the effective profile within this static scope.
Unsupported, conflicting or missing configuration produces `unverified`. Runtime defaults and user-level npm settings are outside this scope.

The report counts changed package locations by intent, and lists dependency edge changes separately. A package reached through another dependency can have shared changes.
`warning` means the inspected graph contains unrelated or shared edits. A warning exits with code 0. `unverified` exits with code 1.
An npm v2 lockfile with a duplicate legacy dependency view needs separate proof when either view changes.
The report covers lockfile drift. It gives no approval for package execution or installation.

When a supported warning has a regeneration command, start from the base in a disposable Git worktree.
Apply the intended manifest change from the head there and run the printed command in the selected npm root. The command requires a populated offline npm cache and disables scripts.
Commit the candidate in that worktree. Repeat the inspection with `--regenerated <candidate-ref>`.
Kit verifies that the candidate keeps the intended manifests, CI profile and target result, with changes limited to the target and its exclusive dependencies.
The original range can still report `warning`. The candidate verdict is under `regeneration.status` in the JSON report.
