# Identity and external report inspection

## Configured identity

Run `kit whoami` for text output. Add `--json` for structured output.
The command accepts no positional arguments.

The identity comes from `[governance.agent]`. It does not authenticate a person or a model session.
An absent identity produces `agent: null`. A missing configuration file is valid.
An invalid or unreadable configuration produces exit 1 and an error, without a fabricated identity.

The report distinguishes two environment decisions:

| Field                | Meaning                                                                               |
| -------------------- | ------------------------------------------------------------------------------------- |
| `config_environment` | The configuration overlay selected by `--env`, `KIT_ENV`, `NODE_ENV`, or the default. |
| `environment`        | The access environment used by governance.                                            |
| `environment_source` | `config`, `env`, `git`, or `default`, according to the governance decision.           |

An explicit `[governance].environment` overrides runtime and branch detection for access.
The report uses the same decision as the operation gate.
Changing the configuration overlay does not itself select an access environment.

Enabled governance reports both stored usage and effective limits, including default limits.
Token limits must be finite and nonnegative. Fractional token limits are allowed.
Operation limits must be nonnegative safe integers, at most `9007199254740991`.
Omitted limits use the defaults. An invalid limit must not disable the budget gate.
The defaults are 1,000,000 tokens per day and 100 operations per hour. The token limit counts nothing yet (see below).
An explicit zero is a zero allowance. It does not disable a limit.
Invalid budget state produces an error. It must not become zero usage.
Inspection does not increment or persist budget counters.

Governed operations charge their allowance before execution. Concurrent CLI and MCP calls share the ledger in the requested directory.
A normal return keeps the charge, including a reported failure. A thrown operation refunds its own charge when storage permits.
A refund cannot subtract usage from a later period or a replacement ledger.
Token estimates use JavaScript number precision. Refunds remove negative and near-zero rounding residue.
A process crash keeps the charge until the normal period reset. It does not grant unused allowance automatically.
An admission storage error stops execution. A refund storage error records the failed operation and the refund failure.
The audit metadata uses `phase: "budget-refund-failed"` and retains the original operation error.

Read-only mode retains its non-writing accounting behavior. Inspection and advisory budget checks do not reserve capacity.
The ledger counts operations and supplied token estimates. It does not measure money transfers or provider invoices.
No caller supplies a token estimate today, so the token count stays at 0 and `max_tokens_per_day` never blocks.
`kit usage --tab memory` reports the tokens indexed from harness transcripts, after the fact.

The local `.kit-budget-lock.sqlite` file coordinates short ledger updates through SQLite.
Do not delete or replace it while Kit processes run. Process exit releases its lock without manual cleanup.
Keep it and `.kit-budget.json` out of version control.
A failed JSON replacement preserves the previous complete ledger. File data is synced before replacement.
Power-loss durability and network filesystems require separate validation.
Use trusted parent directories and one lock-module instance per process. Separate worker-thread instances are unsupported.
All concurrent writers must use this protocol. Older Kit versions and direct file edits do not honor the lock.

Displayed identity fields mask recognized credentials and remove terminal control sequences.
The configuration remains unchanged.

## Governance inspection

Run `kit governance` or its documented alias, `kit governance status`.
No other positional arguments or command-specific flags are accepted.
The report uses the effective configuration and the same access environment decision as the operation gate.
It shows read-only mode, budget enforcement, stored usage, and configured agent fields.
It does not reserve budget or update the revocation cache.

Enabled revocation performs a fresh GET with a five-second limit. The response must contain a boolean `revoked` field.
A revoked agent or an unverified response produces exit 1. Disabled revocation performs no request.
This fresh report does not certify every operation or provider connection. Operation gates can also apply cached revocation policy.
The operation cache distinguishes project, endpoint, and agent ID. A failed forced refresh invalidates its earlier permission.
See [governance](../GOVERNANCE.md#6-access-revocation) for cache intervals and containment limits.
Invalid configuration or unreadable budget state produces exit 1 before the report starts.
Unknown configuration fields remain accepted, but warning output masks recognized credentials and removes terminal controls.

## Temporary project approval

Run `kit auth elevate` from an interactive terminal. The default scope is `all` and the default duration is 15 minutes.
Use `--scope <scope>` for a narrower scope. Use `--ttl-minutes <N>` for an integer duration from 1 through 240 minutes.
Explicit invalid environment or flag durations are refused. They do not fall back to the default.
Run `kit auth elevate --list-scopes --json` to inspect scopes without approval.

Only `y` or `yes`, without regard to case, confirms a plain prompt.
An empty answer, arbitrary text, input termination, or a 15-second timeout refuses approval.
Configured TOTP uses an authenticator code. Piped input cannot grant approval, even with a valid code.
The existing `KIT_ELEVATED=1` CI override remains separate and produces an audit event when a gate uses it.

A signed approval marker includes the canonical project directory and a unique grant ID.
A copied marker does not authorize another project. A directory alias resolves to the same project.
Legacy markers without project binding or a grant ID require fresh approval. A moved project also requires fresh approval.
Marker verification never creates or repairs a machine key. A malformed key prevents new approval.
The marker and local key do not protect against a principal that controls the machine-local authority or signing key.

Run `kit auth status --json` for `{ active, state }`. This inspects local approval, not provider credentials or permissions.
Run `kit auth revoke` to remove the project marker. A removal failure returns exit 1 and warns that approval may remain active.
Repeated removal succeeds when the marker is absent. Read-only mode refuses marker mutation and TOTP enrollment.
Kit stores current grant authority in `~/.kit/elevation-authority/grants.sqlite`, outside the project directory.
Restored markers cannot reactivate consumed, revoked, or superseded approval.
A new approval replaces the previous grant for that project. Directory aliases share the same authority.
Concurrent one-shot requests can consume one grant only once, including a grant with scope `all`.
Kit checks expiry again after it acquires the authority lock.
An older request cannot consume a replacement grant. Fresh approval permits another request in the same process.
The authority store requires trusted parent directories and a local filesystem with working SQLite locks.
Missing or unreadable authority refuses access. Inspection never creates the authority store.
A failed audit write refuses the operation after consumption. Request fresh approval before retrying.
The CI override permits one one-shot request per operation per process. It does not consume a separate human grant.

Run `kit auth setup-totp` to create the local authenticator secret and display its provisioning details.
Use `--issuer <name>` and `--account <name>` for labels. Existing enrollment requires explicit `--overwrite`.
Concurrent setup calls without `--overwrite` return one successful enrollment with a usable credential.
Kit publishes complete secret files. A failed competing setup cannot replace the winning credential.
Missing values, repeated flags, and flags from another auth subcommand fail before policy activation.

### TOTP recovery

Elevation refuses an unreadable, empty, whitespace-only, or malformed secret file. It also refuses
directories and symlinks, including dangling symlinks and symlinks to valid secrets. Only an absent
enrollment file permits the YES prompt when no environment secret is configured.

Repair the file, or run `kit auth setup-totp --overwrite` to replace a file or symlink. Symlink
replacement leaves the target unchanged. A new secret makes the old authenticator entry stop working.
The overwrite option cannot replace a directory. Move the directory aside and keep its contents.
Then run `kit auth setup-totp` to enroll a new secret. Do not delete the directory as a recovery step.

## External scanner reports

Run `kit ingest sarif report.sarif`, `kit ingest osv report.json`, or
`kit ingest cloudflare-audit <run-dir>` (or the `findings.json` inside it).
Add `--json` for structured output.
Use `--` before a report filename that starts with a hyphen.

Kit ingest reads one local report and prints normalized findings.
It does not store findings, launch a scanner, or contact a cloud service.
It suppresses post-command registry notices, including in interactive use.

Exit 0 confirms a valid import, including reports with findings.
A completed SARIF scan without findings has a run with an empty results array.
Missing results, a stopped run, or a reported execution error indicate a coverage gap.
A partial report with readable findings prints them and adds `"coverage": "partial"` to JSON output.
A partial report without findings exits 1. Kit reads SARIF 2.1.0.
SARIF findings include `sourceEvidence` in JSON. A located finding gives the report's file URI,
physical line, and source pattern when the report names one. Kit accepts direct and indexed artifact locations.
A finding with missing or invalid source coordinates remains visible and states that evidence status.
Invalid artifact references leave coverage incomplete and retain any readable locations.
`kit scan --sarif` exports the validated locations and preserves their source patterns on reimport.
When a location has no line, Kit keeps its validated file and pattern labels. The export keeps these labels without adding a physical position.
During a scan, Kit keeps SARIF findings with different fingerprints separate unless they share an advisory ID.
Kit applies a SARIF suppression only when each mark is accepted and has a `justification` of at least
eight characters after trimming. A mark with no status counts as accepted.
Kit keeps results with an unreasoned mark and reports their count.
A source comment mark (`kind: "inSource"`, such as Semgrep's `// nosemgrep`) suppresses the result
without a reason, because Semgrep writes no justification. Kit prints a warning with their count and
reports it as `inSourceSuppressions` in JSON.

An OSV package without advisories must include a name, version, and ecosystem, or a full Git commit hash.
Kit accepts the package inventory from OSV-Scanner's `--all-packages` output.
An advisory group that refers to a missing advisory makes the report incomplete.
Kit retains the advisories it can read. An invalid source record makes the import incomplete.
A missing source record leaves the advisory visible with the available labels.
OSV findings retain the reported file with its package version or Git revision.
The SARIF result property `sandstreamKit/findingSources` keeps this association through export and import.

`kit scan` reports incomplete delegates separately from their findings.
Kit merges findings from several delegates by advisory id (CVE or GHSA), or by finding name when there is none.
A merged row lists every delegate that reported it, for example `[osv-scanner, trivy, grype: same advisory id, not independent confirmations]`.
Those delegates read one advisory record, often from a shared feed, so the list is not corroboration.
In `--json`, the finding's `scanners` array holds the same list.
`kit scan --strict` rejects incomplete coverage.
`kit scan` exits 1 when no delegate completed a scan, because an exit 0 there is a verdict with no evidence.
`kit scan --allow-no-scanners` accepts that as a warning. `--strict` still rejects it.
A required delegate must complete its scan before the scanner gate can pass.
A baseline update also needs a completed scan and an approved scanner gate.
The SARIF export records each delegate's status and keeps coverage gaps visible on import.
The Socket delegate checks the reported policy verdict and the process exit status.
The Socket report does not identify the policy data used for that scan.
Kit records Socket coverage as partial and retains reported policy violations.
A Socket result cannot satisfy a required delegate, strict mode or a baseline update.
An error without a policy verdict indicates that the scan did not complete.
For a directory scan, Grype reports the scoped package inventory alongside its findings.
Kit accepts a file label only when the inventory ties the file to the reported advisory and package.
Kit discards Grype's placeholder line numbers.
An unmatched file claim keeps the finding and makes coverage partial.
If Grype reports no packages, a required Grype delegate cannot pass.
An unreadable inventory or one that does not match the project makes coverage incomplete.
Trivy checks the native package or configuration inventory before accepting its SARIF findings.
Kit reports a run with no applicable inventory separately from a completed scan without findings.
JSON output includes the reported package or check count when Kit can verify it.
For configuration scans, Kit requires checked Dockerfile and Compose targets and Terraform modules from its bounded project discovery.
Kit retains the location and severity of secret findings and removes the matched secret text.
Semgrep provides its scanned file count and SARIF findings from the same execution.
Kit pairs each Semgrep JSON result with one SARIF result of the same rule, file, line and column.
A result in one report but not the other makes coverage incomplete.
The exception is a SARIF result with a suppression, such as a `nosemgrep` comment, because Semgrep's JSON leaves it out.
Kit ignores the `requires login` fingerprint that Semgrep OSS writes on every result, so results on different lines stay separate.
A required Semgrep scan needs verified file coverage.
Snyk reports the target files and dependency count from the same run.
Kit compares that count and the issue IDs with the SARIF report.
A scoped Snyk run can report zero dependencies.

An OSV finding names a package, so it carries one more fact: whether the source of the project in
the current directory imports that package. The line is one of:

- `imported by project source: a.ts, b.ts (+N more)`
- `not imported by project source; in the lockfile as a dependency of <pkg>`
- `not imported by anything kit read (dynamic or generated imports are not seen)`
- `import use not checked: <reason>`

In `--json` it is the `importFact` object on the finding (`status`, `text`, and `files`, `via` or
`reason`); `package` holds the name and ecosystem the report gave. The fact never changes a
finding's severity, status or order. It is a text-level read of npm/Node and Python source with
no model and no network: an import statement inside a comment counts, an import built at run time
or started from a script does not, and it says nothing about whether the vulnerable code is
called. Only `package-lock.json` (version 2 and 3) is read for the dependency that brings a
package in. A PyPI name can differ from its import name, so a Python package no file imports is
reported as not checked unless its import name is on kit's short list. When the walk hits its
bound (20,000 source files, 1 MB per file) the fact is `import use not checked`, never a partial
answer. `kit scan` and `kit check` do not print the fact yet.

`cloudflare-audit` reads the `findings.json` that Cloudflare's security-audit skill writes and
validates. kit checks only the fields it reads: the verdict, a unique fingerprint, the title, a source
trace with files and positive lines, and the overall severity of a confirmed record. A `confirmed`
record becomes a failure at its own overall severity (`informational` becomes `low`). A
`needs_validation` record becomes a `low` warning whose detail starts with "unverified". A `rejected`
record is counted in a note on stderr and not imported. The model judged these records; kit maps them
and does not judge them again.
Before it reads a single finding, kit checks that the run says it finished. It reads two more
files that the skill writes into the same directory as `findings.json`:

- `run-metadata.json`, whose `run_status` must be `complete`;
- `coverage-ledger.json`, where no unit may still be `planned`, `in_progress`, `candidate`,
  `blocked` or `deferred`.

The run fails if either file is missing or unreadable, if `run_status` has any other value
(`incomplete`, `in_progress`, an unknown value, or none), or if the ledger leaves a unit
unfinished. A failed run exits 1 with `reportGap: "partial"`, whatever `findings.json` holds. Kit
still prints the findings that the run reported, after a header. The header names the status and
its `incomplete_reason`, or the first ten unfinished units and their states, and says that the
findings are a floor, not the whole picture. The `--json` output has the findings and `count`,
together with `ok: false`, `error` (the gap), `coverage: "partial"` and `reportGap: "partial"`. If
`findings.json` itself cannot be parsed, the error is the gap alone. An empty `findings.json` from
an unfinished run is not evidence of a clean target. A ledger unit cannot be tied to one finding,
so an unfinished unit fails the whole run.

The JSON report includes each distinct trace location in order, with its file and line.
A simple step kind becomes part of the pattern identifier. Other steps use a generic trace pattern.
Kit omits trace descriptions and scope text.
A damaged Cloudflare report retains readable findings with unique fingerprints.
A report without readable findings exits 1 if its coverage is incomplete.
JSON errors include `ok: false`, `error` and an evidence status in `reportGap`.
A missing report file has status `missing`. A file Kit cannot read has status `unavailable`.

The output states that an external report does not verify the current account state.
Displayed findings mask recognized credentials and remove terminal controls.
The parser retains original identities for other consumers.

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
npm audit does not supply physical line numbers.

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

The JSON result shows separate coverage for CISA KEV and FIRST EPSS.
A complete empty response confirms that the feed returned no matches for the request.
Kit keeps readable marks from partial replies. Those replies cannot clear the strict check or refresh the cache.
A verified EPSS response can cache the absence of a score for each requested CVE.
Kit reuses verified cache records for less than 24 hours.
Kit refuses a CISA release older than the last verified release.
Kit accepts EPSS score dates from the current UTC day and the previous UTC day.
Kit requires complete responses from the configured feed addresses and refuses redirects.
The previous cache format supplies fallback marks until Kit reads a verified response.
Concurrent Kit processes merge verified updates before they replace the cache file.

## Global behavior

Help and version requests take precedence and do not run the inspection handler.
An existing invalid or unreadable configuration stops dispatch before read-only activation.
A missing configuration file retains each command's existing behavior.
Help and version remain available when configuration is invalid.
Initial read-only activation can append a local audit event.
That event does not grant permission for the inspection command to write.
Unknown flags are rejected before policy activation.
Hook gates use their blocking exit code, 2, for an unknown flag.
