# Check and finding source evidence

Per-check source evidence, location, and coverage rules for `kit check`, `kit scan`, and `kit gha-audit`. See [INSPECTION_COMMANDS.md](./INSPECTION_COMMANDS.md) for identity, governance, approval, and external report contracts.

## Client-exposure check evidence

Each `[scan.client_exposed_allow]` exception needs a text reason of at least eight characters after
trimming. An invalid exception leaves the finding active. The JSON result gives the declaration's
file, line, and rule for names read from `.env*` files.

## Agent write policy evidence

The agent write policy check reports each unrecognized operation in `[policy.agent_writes]`.
It takes the source position from the same `.kit.toml` content it checks.
When Kit cannot identify the position, it reports the file and rule without a line number.

## Dotenv ignore evidence

The dotenv ignore check reports tracked files, unignored files, and failed Git rule probes separately.
Git evaluates all effective ignore rules. A failed probe identifies the checked pattern.

## Stored memory finding evidence

The stored memory check reports a database row label and rule for each detected finding.
Finding sources omit message text, database paths, and file line numbers.
When a row cannot be inspected or identified, the report marks coverage as partial and keeps known findings.

## Git hook wrapper evidence

Kit reports the managed wrapper's physical line when it can verify the entrypoint statement.
If Kit cannot verify a line, it reports the wrapper and rule without a line number.

## Agent gate liveness sources

Kit reports the settings file and verified line for a gate command that cannot start.
For a missing gate, the report names the install marker or user settings when those establish installation.
For a linked worktree with missing gates, the report names the rule without exposing the other checkout's path in source evidence.

## Lockfile index evidence

Kit checks the detected manifests against exact paths in the governed project's Git index.
A missing lockfile finding names the observed manifests. An unreadable index leaves the check unverified.

## Runtime publisher evidence

Runtime findings name the installed version and the publisher record that supports the result.
Security findings identify the relevant releases and advisory IDs. The upgrade hint names the latest patch.
An incomplete publisher feed can leave a confirmed finding with partial coverage.

## Vendor CLI pin evidence

For vendor CLI drift, Kit reports the accepted field in `.kit/cli-lock.json` for the affected platform.
Kit reads the pin and its source position from one snapshot. An unavailable or malformed pin leaves verification incomplete.

## Git hook directory evidence

For a missing or external Git hook directory, Kit reports the effective `core.hooksPath` rule.
It includes the file when Git identifies a source inside the checked project.
For a hook without a context policy, Kit reports the observed pre-push hook.
Kit adds a line number only when it can verify the command in the same file content.

For configured hooks, missing, nonexecutable, outdated and unverified files fail the check.
An observed entry inside the project can carry a file label. Missing and external hooks carry the rule.
One file observation binds execute mode and content. Unreadable or changing content leaves verification incomplete.

## Git email evidence

Kit checks Git's effective `user.email` setting and masks the address.
A publishable-address finding names the configuration file when Kit can safely identify it inside the project.
The report gives the rule without a line number.

## Device override evidence

When `KIT_DEVICE_ID` is active and a local memory store exists, the finding names the environment variable.
It omits the override value and the store path.

## Memory hook liveness evidence

Kit reads the install markers and lifecycle settings for Claude Code and Codex.
Confirmed missing hooks name the event and the evidence from the marker or settings.
Kit uses standard location labels when it can identify them and gives only the role for private paths.
Unreadable or unrecognized settings leave verification incomplete. The check inspects declarations without running hooks.

## Agent environment finding sources

Endpoint and preload findings can show the line of the effective environment setting in Claude Code JSON.
Kit derives the line from the same settings content it checks.
A process environment finding shows the variable and rule.
These source fields omit the values of the settings.

## Agent MCP finding sources

Cleartext MCP findings show the endpoint origin. The origin includes the protocol, host, and port.
The source cites the effective URL property in the original JSON when Kit can locate it.
For TOML and stdio findings, Kit reports the known file and rule.
Plugin findings use the rule when the source has no safe file alias.

## Agent hook and script finding sources

Hook and agent script findings cite the first text match for each rule in the same file content.
An inline settings command cites the settings file and rule.
A hook that names a verified project script can cite the file without a line.
An external or unreadable configured script leaves the check incomplete.

## Disk encryption finding sources

On macOS, a FileVault finding cites the observed status.
On Windows, Kit requires one recognizable report for volume C before it cites BitLocker status.
BitLocker findings distinguish suspended or disabled protection from a fully decrypted volume.
Conflicting or unavailable status leaves verification open.
On Linux, detection of a crypt block device leaves the memory store volume unverified.

## Memory storage path evidence

Kit compares the memory directory and any explicitly selected database path with the checked Git working tree.
Relative settings use the storage process working directory.
The comparison uses path names. It does not open a database or follow symbolic links.
Findings name the setting and rule without printing configured paths.
An in-memory or temporary SQLite database has no configured persistent path.
SQLite file URIs and Windows drive-relative paths leave verification incomplete.

## Security watch freshness evidence

The watch check reports the age of the last recorded run.
A stale result cites the effective timestamp in the same cache content.
When the cache is missing, a regular scheduler file can support a finding that names the file.
Kit checks the presence of the file. Scheduler activation remains unverified.
An unreadable cache or invalid timestamp leaves verification incomplete.
A recent run with an unverified ranking reports its age and leaves the ranking unverified.

## Sentinel suppression evidence

Sentinel applies one reviewed mark for an exact finding ID.
Legacy, duplicate, malformed and unreadable marks leave proposals visible.
The report names the mark by its file and array key. It includes a verified table line when available.
The reason stays in the mark file. Applied marks name the matched finding ID.

## Anonymous database access evidence

`kit check --json` reports the migration file, line, and rule for each finding about anonymous
database access. Kit follows the migration order to report the grants and policies that still apply.
Kit tracks table and column grants to `anon` and `PUBLIC` separately. A read grant from either role
can still allow access after the other role loses its grant. A schema grant covers tables that exist
when the statement runs. Revoking the grant option alone leaves the read grant in effect.
The Supabase default grant points to the table declaration. An explicit RLS disable adds its own location.
Kit keeps findings from readable migrations during an incomplete scan. The result identifies the
reading or parsing gap and reports partial coverage.

## OSV and Trivy security check evidence

Kit checks the process exit status and the report before it verifies coverage.
The JSON security rows use `evidenceStatus` to distinguish complete, complete-empty, missing, malformed, partial, unsupported, and unavailable evidence.
Kit keeps readable findings when the scanner returns incomplete evidence.
The strict security gate fails a check whose coverage remains unverified.
The project OSV check asks for clean packages in the report so their source paths remain visible.
It compares those paths with the Go, Rust, PHP, Ruby, and Dart dependency files it discovers.
If OSV omits a file or Kit reaches an inventory limit, coverage remains unverified.
For global npm packages, Kit asks OSV to identify the generated lockfile and report every package
name and version. A missing or mismatched inventory leaves coverage unverified.
Unreadable local manifests and the package folder limit also leave coverage unverified.
Kit reads the npm prefix from the environment, user configuration, and global configuration.
Kit leaves coverage unverified if it cannot read the configuration or resolve the prefix.
In JSON, OSV dependency findings include the reported package version, source file, and each advisory ID.
OSV does not report a physical line for dependency findings. Kit records that position as missing.
When `kit scan` groups repeat findings, it retains distinct package versions and source files.
The OSV delegate in `kit scan` checks its report against a broader inventory of supported source
manifests and lockfiles. The inventory includes npm, pnpm, Yarn, Bun, Python, and JVM files.
A strict scan fails if OSV omits an inventoried file. Kit treats OSV's no-sources response as not
applicable when the inventory is complete and empty.
For a planned Maven SBOM, the OSV report must identify the exact SBOM path.
Kit keeps reported findings if it cannot verify that path or if the file changes during the scan.
For Grype, Kit checks the SBOM path in a native JSON report from the same process as the SARIF report.
Kit also checks that SARIF contains the findings listed in the native report.
For an OSV image scan, Kit resolves the requested reference with Docker and exports that exact
image ID to a temporary archive. Kit compares OSV's reported layer digests with the inspected
image in order. If Kit cannot bind the scan to the image, it keeps the findings and reports
unverified coverage.
Trivy requires a reported target for the scan type.
The JSON security check keeps the advisory ID, package, version, and reported file when available.
A language dependency gets a line when one package inventory entry in the same local target supplies one position.
Kit matches the package name and version and also requires the same package ID when Trivy reports one.
Ambiguous or unavailable positions keep the reported labels. The lines come from Trivy's report.
A Trivy scan of the project must report the local tree: `filesystem` for a plain directory, or `repository` for a git root, which Trivy 0.76 reports for an ordinary clone. Kit reads both the same way.
An image, VM, SBOM, cloud-account or remote-repository report is unsupported for these checks.
Its configuration check compares the report with discovered Dockerfile, Compose, and Terraform targets.
A configuration finding keeps its rule ID. It gets a line when the discovered file has a valid start line in Trivy's cause metadata.
Terraform targets match by directory. If a scanner omits a Compose file, its coverage remains unverified.
The filesystem check covers files and does not inspect a built image.

## npm audit exceptions

Each exception in `audit-exceptions.json` names one advisory.
Give a reason with at least eight characters after trimming outer spaces.
The end date must be a valid calendar date in UTC and at most 90 days ahead.
The exception ends at the end of that date.
The JSON check keeps advisory IDs and package references for each finding, including findings
that have a valid exception. It names the lockfile when Kit verifies the audit scope.
Kit finds the line in the verified lockfile when npm identifies the package entry.
For format 1, Kit locates top-level dependency entries.
If the reported entries and advisory causes cannot be matched, Kit keeps the finding and its available labels.

## Code guardrail finding evidence

JSON output includes the file, line and rule ID when a code guardrail finding has a valid position.
A continued command uses its first line. A finding with an invalid position still fails the check. The report omits secret values.
A rule-specific `kit-ignore` comment requires a reason of at least eight characters after trimming spaces.
If an input cannot be read, the row reports partial coverage and keeps the findings from readable inputs.

## Browser script findings

Kit reads literal script, card input and policy declarations from HTML source.
It excludes HTML comments and keeps the physical lines of tags it reports.
An invalid encoded CDN version is reported as unpinned.
When a candidate file cannot be read, JSON reports partial coverage and keeps confirmed findings.

## Git fallback secret evidence

When TruffleHog is unavailable, Kit scans tracked working-tree text.
The JSON check reports the file, line and pattern for provider-shaped keys and generic Git grep matches.
Generic matches remain unverified. The report omits matched values.
If a candidate file cannot be read, the check reports partial coverage and keeps the findings it has.

## Unpinned action evidence

The GitHub Actions audit reports one warning for each unpinned action and reference in a workflow.
The JSON output includes every physical line that uses that reference. Text inside a YAML block scalar does not count as a workflow step.

## Workflow job evidence

The GitHub Actions audit points to the job-level `if:` key when its condition can skip a check.
For an npm install in a job with credentials, the audit points to the command in that job's `run` step.
A command continuation and its options stay within that step.

## Workflow permission evidence

The GitHub Actions audit points to the grant for workflow-level ID tokens and unused job ID tokens.
For model permissions, it reports the source line of each matching grant.

## Workflow secrets context evidence

The GitHub Actions audit gives one warning per workflow when a step requests the complete secrets context.
The warning includes the source line for each occurrence.

## Workflow trigger evidence

The GitHub Actions audit reports the physical lines for privileged workflow events and the code they run.
The merge check uses the events declared in `on:`. Comments and branch filters do not declare events.

## Local CI pipeline evidence

`kit gha-audit --json` reports local GitLab and Bitbucket pipeline findings with their physical source lines.
Repeated references to the same image keep one warning and list each line.
An unreadable pipeline file leaves coverage incomplete and does not hide findings from a readable file.

## CI gate and deployment evidence

CI gate coverage lists the source lines where supported security commands appear.
A missing command has no source line. Unreadable files leave coverage incomplete and retain readable observations.
Mutable deployment image findings include each readable source line.
A `kit-ignore L3-image-tag` exception requires a reason with at least eight characters after trimming.
Kit accepts the exception in a comment on the same line or on the previous line.

## Optional dependency advisory evidence

The optional OSV summary links each known advisory to its package version and the selected lockfile.
The report uses these as labels because the response supplies no line number.
When a cache lookup is incomplete, the row keeps known advisories and reports partial evidence.
The optional summary keeps the existing dependency check verdict.

## Advisory baseline evidence

A missing `.kit/advisories.json` leaves the comparison disabled.
An unreadable or malformed baseline fails the check. Restore or correct the file before accepting debt.
If the baseline changes during the audit, Kit marks the comparison stale and preserves the current file.
`kit security advisories --accept` creates a missing baseline or updates a valid one after a complete audit.
Before writing, Kit checks that the baseline and audited inputs are still current. Kit serializes its own writers.
The JSON check retains each new advisory ID and package. A verified audit scope supplies the lockfile.
A partial audit retains readable new advisories. Only a complete audit can show that an old entry no longer applies.

## pip-audit finding evidence

The JSON security check keeps each advisory ID with the audited Python package and version.
Kit uses the first matching pin in `requirements.txt` when the file still matches the bytes it read.
If the file changes, Kit keeps the finding from the audit snapshot and omits the file and line.
The result leaves the severity field unset because pip-audit supplies advisory IDs without severity.

## License check evidence

The JSON security check keeps each copyleft finding with its package, version, and license.
Kit keeps the reported file as a relative path when it is inside the project. The position stays missing.
Coverage describes the scan report. An incomplete report retains readable findings and leaves coverage unverified.
An accepted license requires an exact match and a reason in `[licenses.allow]`.

## Bumblebee finding evidence

The JSON security check lists the affected package and the reported file and catalog rule.
Bumblebee does not supply a line number. Kit records the position as missing.
Invalid file or rule labels do not remove the finding.

## GuardDog security check evidence

Enable GuardDog with `KIT_GUARDDOG=1` or `guarddog = true` under `[scan]`.
Kit checks `package.json` first and uses `requirements.txt` when the npm manifest is absent.
The npm check covers `dependencies` and `devDependencies`.
GuardDog selects and scans registry versions for these declarations. It fetches their artifacts from npm or PyPI.
Kit checks that the report covers each package and each exact version it can identify.
For a single range, Kit uses GuardDog's registry version selection.
Private artifacts, lockfile resolutions and transitive dependencies are outside this check's coverage.
Unsupported declarations, such as local npm dependencies or pip requirement includes, leave coverage unverified.

GuardDog writes an array of dependency results to stdout.
A successful empty array verifies an empty manifest within the selected scope.
A missing target or report, malformed output, package omissions and scanner errors leave coverage unverified.
Kit retains reported malware indicators and the strict security gate fails when coverage is unverified.
GuardDog 3.2 reads an npm archive's `package.json` from `package/` or from a folder named after the package.
When an archive uses another root folder, such as `node v22.20/` in `@types/node` 22.x, its `metadata_mismatch` rule fails to run.
Kit then reruns that one rule. It fetches the exact version's registry document and tarball from registry.npmjs.org and checks the tarball's integrity.
It writes the archive's `package.json` under `package/` in a temporary folder and runs `guarddog npm scan` on it with the registry document as `--metadata`.
If any step fails, for example where GuardDog's kernel sandbox is unavailable, the package stays unverified.
GuardDog 3 `capability-*` rules list what package code can do, such as spawning processes or opening connections.
Kit does not count them as malware indicators, because GuardDog forms a risk only from a threat rule.
Threat and metadata rule findings count. A report kit cannot read keeps GuardDog's own `issues` count.
In JSON, Kit records the package, archive-relative file, line, and rule for active source findings.
Kit marks missing or invalid positions and does not copy matched code or scanner messages.
The check runs GuardDog each time. The report has no artifact digest or ruleset identity for reuse.
Kit ignores legacy GuardDog verdict files.

`guarddog-exceptions.json` at the repository root holds reviewed GuardDog false positives, as a JSON list.
Each entry names `package`, an exact `version`, one `rule`, one `file` inside the package and that file's `sha256`, with a `reason` and an `expires` date at most 90 days ahead:

```json
[
  {
    "package": "prettier",
    "version": "3.10.1",
    "rule": "threat-runtime-obfuscation",
    "file": "index.mjs",
    "sha256": "efa4ff19afa80e7e5531273138ffe61dd0749d36c14a5299dfc742d5e2363171",
    "reason": "Line 12306 is the bundled json5 Unicode ID_Start table, used only in a test() call",
    "expires": "2027-02-25"
  }
]
```

An entry covers a source finding only when the package is installed at that version under `node_modules` and the installed file has that SHA-256.
Another version, rule or file, changed bytes, a missing install or a past expiry date cover nothing, and the check detail names each entry that did not apply.
A rule that fails to run and a metadata finding cannot be excepted.
Read the flagged file in the registry tarball before you add an entry, and write what you saw in `reason`.

## Exploit intelligence in scan results

The JSON result shows separate coverage for CISA KEV, ENISA EU KEV and FIRST EPSS.
A CVE that only ENISA lists counts like one from CISA, and its mark has `list: "ENISA"`.
A complete empty response confirms that the feed returned no matches for the request.
Kit keeps readable marks from partial replies. Those replies cannot clear the strict check or refresh the cache.
A verified EPSS response can cache the absence of a score for each requested CVE.
Kit reuses verified cache records for less than 24 hours.
Kit refuses a CISA release older than the last verified release.
Kit accepts EPSS score dates from the current UTC day and the previous UTC day.
Kit requires complete responses from the configured feed addresses and refuses redirects.
The previous cache format supplies fallback marks until Kit reads a verified response.
Concurrent Kit processes merge verified updates before they replace the cache file.
