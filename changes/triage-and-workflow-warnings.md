### Added

- **`kit gha-audit` warns about an agent with approvals off that can reach a secret, on any trigger**
  (medium). Until now only triggers an outsider can start were read. The agent's own model key is not
  counted, and neither is a secret that only another step holds (`src/gha-agent-posture.ts`).
- **`kit gha-audit` warns when an untrusted job can write a shared build cache**: Bazel, Turborepo,
  Nx Cloud and sccache remote caches, and `cache-mode: write` on a trigger an outsider can start. A
  cache set to read only is not reported. Settings in `.bazelrc`, `turbo.json` or a script are not read
  (`src/gha-shared-cache.ts`).

### Changed

- **`kit triage` counts a warning once per file and rule.** The line lists every line number and the
  number of hits. The verdict is unchanged: it never depended on the number of warnings.
- **`kit ingest` counts a SARIF result with `level: none` and no `security-severity` as information**,
  not as a LOW failure. The number is printed, and `--json` holds it as `informational`.
