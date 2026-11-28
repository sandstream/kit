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
The defaults are 1,000,000 tokens per day and 100 operations per hour.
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
`kit ingest cloudflare-audit findings.json`.
Reports must be regular files in UTF-8 and at most 16 MiB.
Add `--json` for structured output.
Use `--` before a report filename that starts with a hyphen.

Kit ingest reads one local report and prints normalized findings.
It does not store findings, launch a scanner, or contact a cloud service.
It suppresses post-command registry notices, including in interactive use.

For a report-only import, exit 0 confirms a valid import, including reports with findings.
A completed SARIF scan without findings has a run with an empty results array.
Missing results, a stopped run, or a reported execution error indicate a coverage gap.
A partial report with readable findings prints them and adds `"coverage": "partial"` to JSON output.
A partial report without findings exits 1. Kit reads SARIF 2.1.0.
SARIF findings include `sourceEvidence` in JSON. A located finding gives the report's file URI,
physical line, and rule ID. Kit accepts direct and indexed artifact locations. A finding with
missing or invalid source coordinates remains visible and states that evidence status.
An invalid artifact index marks the report incomplete and keeps independently valid locations.
`kit scan --sarif` exports each validated location and its source pattern.
Kit stores the source pattern in the location's `sandstreamKit/sourcePattern` property for import.
When the report supplies a file without a line, Kit keeps its file and pattern labels.
When it supplies only a rule ID, Kit keeps that label without a physical position.
Kit keeps a finding with unverifiable source evidence and marks the report partial.
This also applies when another occurrence of the finding has a usable source.
SARIF export carries these labels in the result's `sandstreamKit/reportedSources` property.
The report still has no physical position for those labels.
Export keeps distinct finding fingerprints as digests and keeps review findings as reviews.
Kit applies a SARIF suppression only when each mark is accepted and has a `justification` of at least
eight characters after trimming. Kit keeps results with an unreasoned mark and reports their count.

An OSV package without advisories must include a name, version, and ecosystem, or a full Git commit hash.
Kit accepts the package inventory from OSV-Scanner's `--all-packages` output.
An advisory group that refers to a missing advisory makes the report incomplete.
Kit retains the advisories it can read. An invalid source record makes the import incomplete.
A missing source record leaves the advisory visible with the available labels.
OSV findings retain the reported file with its package version or Git revision.
The SARIF result property `sandstreamKit/findingSources` keeps this association through export and import.

`kit scan` reports incomplete delegates separately from their findings.
`kit scan --strict` rejects incomplete coverage.
A required delegate must complete its scan before the scanner gate can pass.
A baseline update also needs a completed scan and an approved scanner gate.
The SARIF export records each delegate's status and keeps coverage gaps visible on import.
The Socket delegate checks the reported policy verdict and the process exit status.
The Socket report does not identify the policy data used for that scan.
Kit records Socket coverage as partial and retains reported policy violations.
Policy findings keep available alert types and package identities without creating source positions.
A Socket result cannot satisfy a required delegate, strict mode or a baseline update.
An error without a policy verdict indicates that the scan did not complete.
For a directory scan, Grype reports the scoped package inventory alongside its findings.
Kit accepts a file label only when the inventory ties the file to the reported advisory and package.
Kit discards Grype's placeholder line numbers.
For an npm lockfile in format 2 or 3, Kit locates a matching package and version after the scan.
Kit keeps the file label when more than one lockfile entry matches.
An unmatched file claim keeps the finding and makes coverage partial.
If Grype reports no packages, a required Grype delegate cannot pass.
An unreadable inventory or one that does not match the project makes coverage incomplete.
Trivy checks the native package or configuration inventory before accepting its SARIF findings.
Kit reports a run with no applicable inventory separately from a completed scan without findings.
JSON output includes the reported package or check count when Kit can verify it.
For configuration scans, Kit requires checked Dockerfile and Compose targets and Terraform modules from its bounded project discovery.
Kit retains the location and severity of secret findings and removes the matched secret text.
Semgrep provides its scanned file count and SARIF findings from the same execution.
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
The JSON report includes each distinct trace location in order, with its file and line.
A simple step kind becomes part of the pattern identifier. Other steps use a generic trace pattern.
Kit does not copy trace descriptions or scope text.
A damaged Cloudflare report retains readable findings with unique fingerprints.
A report without readable findings exits 1 if its coverage is incomplete.
JSON errors include `ok: false`, `error` and an evidence status in `reportGap`.
A missing report file has status `missing`. A file Kit cannot read has status `unavailable`.

The output states that an external report does not verify the current account state.
Displayed findings mask recognized credentials and remove terminal controls.
The parser retains original identities for other consumers.

To verify a historical SARIF observation for a specific artifact and scope,
supply an independently reviewed [deployment receipt](DEPLOYMENT_OBSERVATIONS.md).

## Client-exposure check evidence

Each `[scan.client_exposed_allow]` exception needs a text reason of at least eight characters after
trimming. An invalid exception leaves the finding active. The JSON result gives the declaration's
file, line, and rule for names read from `.env*` files.

## Policy, dotenv and stored memory findings

The agent write policy check reports each unrecognized operation in `[policy.agent_writes]`.
It takes the source position from the same `.kit.toml` content it checks.
When Kit cannot identify the position, it reports the file and rule without a line number.

The dotenv ignore check reports tracked files, unignored files, and failed Git probes separately.
Git evaluates all effective ignore rules. A failed probe identifies the checked pattern.

The stored memory check reports a database row label and rule for each detected finding.
Finding sources omit message text, database paths, and file line numbers.

## Git hook and lockfile sources

Kit reports the managed wrapper's physical line when it can locate the affected statement.
An observed missing gate can carry the install marker or settings file as a source label.
The report gives a line number only when the observed content supports it.

For a missing or external Git hook directory, Kit reports the effective `core.hooksPath` rule.
It includes the file when Git identifies a source inside the checked project.
For a hook without a context policy, Kit reports the observed pre-push hook.
The same read provides the command's line when Kit can verify it.

The hooks category reports the inspected file and rule for confirmed file-mode and command findings.
A missing hook has a rule label. An unreadable hook leaves verification incomplete.

The lockfile check compares the detected manifests with paths in the governed Git index.
A missing lockfile finding names the manifests. An unreadable index leaves the check unverified.

## Memory hooks, device overrides, and Git email

A confirmed missing memory hook reports its agent and lifecycle event.
Kit can include the verified default installation marker or settings path as labels.
An unreadable or malformed settings file leaves verification incomplete.

Device override findings name `KIT_DEVICE_ID`. The finding omits the value and store path.
The Git email check uses Git's effective `user.email` and masks the address.
It reports an available project-relative Git origin without a line number.

## Agent settings and host observations

Endpoint and preload findings can carry the line of the effective JSON environment setting.
Kit derives the line from the same settings content it checks.
A process environment observation names the variable and rule.

Agent audit results can cite the inspected MCP, hook, or agent settings file.
When the inspection confirms a physical line, the finding includes that line.

Disk encryption findings identify the operating system check and the observed protection state.
The memory directory check names the configuration variable for its path comparison.

## Security watch freshness

A stale watch result cites the timestamp in the accepted cache snapshot.
When the cache is missing, an observed scheduler file can support a finding by its path.
An unreadable or malformed cache leaves verification incomplete.

## Runtime and vendor CLI sources

Runtime findings name the installed version and the publisher source that supports the verdict.
The security finding identifies the relevant release or advisory. The upgrade hint names the latest patch.
An incomplete publisher feed can leave a known finding with partial coverage.

For vendor CLI drift, the source identifies the accepted pin in `.kit/cli-lock.json`.
Kit reads the pin and its source position from one snapshot.
An unavailable or malformed pin leaves verification incomplete.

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
In JSON, OSV dependency findings include the reported source file and each advisory ID.
OSV does not report a physical line for dependency findings. Kit records that position as missing.
When `kit scan` groups repeat findings, it retains each reported source file.
The OSV delegate in `kit scan` checks its report against a broader inventory of supported source
manifests and lockfiles. The inventory includes npm, pnpm, Yarn, Bun, Python, and JVM files.
A strict scan fails if OSV omits an inventoried file. Kit treats OSV's no-sources response as not
applicable when the inventory is complete and empty.
For a planned Maven SBOM, the OSV report must identify the exact SBOM path.
Kit keeps reported findings if it cannot verify that path or if the file changes during the scan.
For Grype, Kit checks the SBOM path in a native JSON report from the same process as the SARIF report.
Kit also checks that SARIF contains the findings listed in the native report.
Kit can locate a unique component in the unchanged CycloneDX input by component ID, package URL,
name, and version. The location refers to the scanned SBOM component.
For an OSV image scan, Kit resolves the requested reference with Docker and exports that exact
image ID to a temporary archive. Kit compares OSV's reported layer digests with the inspected
image in order. If Kit cannot bind the scan to the image, it keeps the findings and reports
unverified coverage.
Trivy requires a reported target for the scan type.
For built images, Trivy must report the requested full local image ID or
match the image ID from the same run's verified OSV archive. A tag or
registry digest alone leaves Trivy coverage unverified. Kit keeps readable
findings and uses local image sources for explicit image IDs.
The JSON security check keeps Trivy's advisory ID, package, version, and scan type.
It keeps a reported package path or language dependency file when Trivy provides one.
Kit uses a reported lockfile line when the package inventory identifies the exact package and file.
If Kit cannot bind that line to the finding, it retains the available file and advisory ID.
Its configuration check compares the report with discovered Dockerfile, Compose, and Terraform targets.
Configuration findings also keep the rule ID when Trivy omits a usable line.
Terraform targets match by directory. If a scanner omits a Compose file, its coverage remains unverified.
The filesystem check covers files and does not inspect a built image.

## npm audit exceptions

Kit checks the package identities in the selected lockfile before accepting a completed audit.
It checks linked workspace manifests before and after the audit.
For a nonempty lockfile, Kit also checks the package locations that npm actually considered.
It binds the live registry request to the npm report when the audit has applicable registry packages.
An offline audit, an incomplete workspace selection or missing proof leaves coverage partial.
Unverified identities make coverage partial and leave reported findings visible.
Kit keeps a verified line for a matching installed dependency even if another package is unverified.
The dependency baseline and publication gate require this coverage check.
Each exception in `audit-exceptions.json` names one advisory.
Give a reason with at least eight characters after trimming outer spaces.
The end date must be a valid calendar date in UTC and at most 90 days ahead.
The exception ends at the end of that date.
The JSON check keeps advisory IDs and package references for each finding, including findings
that have a valid exception. It names the lockfile when Kit verifies the audit scope.
Kit finds the line from the verified lockfile when the reported npm node identifies an entry.
For format 1, Kit locates top-level dependency entries.
If several reported nodes and advisory causes cannot be matched, Kit retains the finding and its available labels.

## CI and deployment findings

GitLab and Bitbucket warnings include the file, line and rule pattern in JSON.
Repeated unpinned image references keep each distinct line in a single warning.
Unreadable CI inputs leave scan coverage unverified. Findings from readable inputs remain available.
Deployment image warnings retain the source lines of mutable tags.
A deployment image exception requires a comment reason with at least eight characters after trimming spaces.
Coverage reports include observed gate commands with their source lines.
A missing gate has no source line.

## GitHub Actions workflow findings

Workflow warnings include the repository-relative file, physical line and rule pattern in JSON.
A repeated unpinned action has one warning with each distinct line that uses it.
Kit uses matched declarations and commands as source evidence.
When a rule has no physical location, its file and pattern remain available as reported labels.

## Code guardrail finding evidence

JSON output includes the file, line and rule ID for each code guardrail finding.
A continued command uses its first line. The report omits secret values.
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

## Dependency surface advisory evidence

Optional OSV results include the package, version and advisory ID.
Kit reports the lockfile used for the dependency graph as a source label.
The lookup provides package facts without physical line numbers.
A partial lookup keeps cached advisory evidence and marks coverage as partial.

## Advisory baseline evidence

A missing `.kit/advisories.json` leaves the comparison disabled.
An unreadable or malformed baseline fails the check. Restore or correct the file before accepting debt.
If the baseline changes during the audit, Kit marks the comparison stale and preserves the current file.
`kit security advisories --accept` still creates a missing baseline or updates a valid baseline after a verified audit.
The JSON check retains each new advisory ID and package. A verified audit scope supplies the lockfile.
A partial audit retains readable new advisories. Only a complete audit can show that an old entry no longer applies.

## pip-audit finding evidence

The JSON security check keeps each advisory ID and the audited Python package and version.
Kit locates the first matching pin in `requirements.txt` when the file still matches the bytes it read.
If the file changes, Kit keeps the finding from the snapshot and omits the file attribution.
Kit reads the line from the original pin. pip-audit supplies no severity for the finding.

## License check evidence

The JSON security check keeps the package, version, license, and file reported for each copyleft finding.
Kit records a missing position because the scanner supplies no line.
An incomplete report retains readable findings and leaves coverage unverified.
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
GuardDog 3 `capability-*` rules list what package code can do, such as spawning processes or opening connections.
Kit does not count them as malware indicators, because GuardDog forms a risk only from a threat rule.
Threat and metadata rule findings count. A report kit cannot read keeps GuardDog's own `issues` count.
In JSON, Kit records the package, archive-relative file, line, and rule for source findings.
Kit marks missing or invalid positions and does not copy matched code or scanner messages.
The check runs GuardDog each time. The report has no artifact digest or ruleset identity for reuse.
Kit ignores legacy GuardDog verdict files.

## Gitleaks history evidence

Run `kit security prescan <path> --only=secret-leak --format=json` to inspect Git history.
Gitleaks findings list the reported Git path, line, rule, and revision in `findingSources`.
The report can refer to a historical file. Kit verifies the report structure without reading the historical file.
Kit omits matched text and scanner log output from the report.
An incomplete scan keeps readable findings and adds a coverage diagnostic.
An explicit request for Gitleaks returns exit 1 when the tool is unavailable or coverage is incomplete.
Both baseline comparison commands report current Gitleaks coverage gaps separately from finding changes.
A current scanner failure leaves earlier findings for that repository unresolved.
Kit can save a `.jsonl.coverage.json` companion for a complete Gitleaks scan with verified history scope.
The current scope proof supports Gitleaks 8.30.1 with its default policy and an ordinary local Git checkout.
It uses the checkout's local Git object store, which must stay intact during the scan.
The original JSONL keeps its findings-only format. The companion binds the exact file bytes and local file generation.
Custom scan policies and unsupported local Git layouts can still report findings. Their comparison scope stays unverified.
Copied reports keep their readable findings. Compare the original local files to verify scope.
A prior Gitleaks finding needs matching scope and a scan started after the baseline finished.
The removal count identifies findings absent from comparable scans.
Older reports and scans with changed policy or history can still show additional findings.
If an earlier finding cannot be checked, both comparison commands list it under `unverified` and return exit 1.
Kit retains readable findings from a damaged report and reports the read gap separately.

## Bumblebee prescan evidence

Use `kit security prescan <path> --deep --only=bumblebee` to require a complete
Bumblebee scan. When the scanner or its catalog is unavailable, too old or
incomplete, Kit retains any readable findings and returns exit 1.
A broad prescan records the coverage gap alongside the other checks.

A saved comparison needs complete scans of the same repository with the same
scanner, profile and catalog bytes. The coverage companion binds this evidence
to the original report. Without matching evidence, Kit reports prior findings
as unresolved.

## License inventory evidence

Kit checks the license report against the installed production packages in the
project. It includes the root and reachable transitive dependencies. Package
names, versions and paths must match. An omitted, unexpected or changed package leaves
coverage incomplete even when the scanner exits successfully.

Kit retains readable license findings when it cannot verify coverage. Linked
or ambiguous installed layouts can also leave coverage incomplete. The root
needs a name and version in the scanner report.
The saved report read limit is 64 MiB.

## Semgrep scan scope

`kit check` and `kit scan` check that each Semgrep finding belongs to the reported in-project scan scope.
Kit checks the reported start line of each position against a bounded read of the file after the scan.
An unreadable file or a position outside the file leaves the finding visible and marks coverage incomplete.
The finding keeps its reported file and rule. Its evidence records an invalid position.
Both commands keep every position they can verify. Kit derives source evidence from the scan scope and rule.
Kit reads at most 8 MiB per source and caps the combined read at 64 MiB per scan.
The line check uses the file observed after the scan. Proof of the scanned bytes requires a retained input.
Both commands collect native JSON and SARIF in the same Semgrep run.
Kit reports native suppression claims as unverified and keeps their findings active.
The mark carries the available finding location and rule.
A missing or inconsistent companion report makes coverage incomplete. Readable findings remain visible.
The `kit scan` JSON and SARIF outputs include this mark as a separate observation.
The required SAST job follows the separate [Semgrep gate policy](SEMGREP-GATE.md).

On macOS arm64, an operator can supply an independently reviewed retained runtime for reason checks.
Set `KIT_SEMGREP_REASON_SNAPSHOT` to the absolute canonical path of the private runtime snapshot outside the project.
Set `KIT_SEMGREP_REASON_SHA256` to its reviewed snapshot manifest digest.
The supported snapshot contains `manifest.json` and `tree`. The tree holds Python 3.12 in `bin/python3.12`, its runtime libraries, and Semgrep CE 1.184.0 in `lib/python3.12/site-packages`.
Use the Kit snapshot capture library to retain the reviewed installation and record its digest.
From a built Kit checkout, run the following with the reviewed runtime tree and a new private snapshot path.

```sh
node --input-type=module - "$RUNTIME_TREE" "$RETAINED_SNAPSHOT" <<'JS'
import { captureIncomingSnapshot } from './dist/incoming-trust/snapshot.js';
const [tree, snapshot] = process.argv.slice(2);
const { digest } = captureIncomingSnapshot(tree, snapshot, {
  maxEntries: 20_000,
  maxBytes: 440 * 1024 * 1024,
  maxFileBytes: 240 * 1024 * 1024,
});
console.log(digest);
JS
```

Both commands recheck eligible marks with a single local rule file and explicit matching targets on separate read-only volumes.
The recheck keeps the rule file's relative path and the command's rule ID mode.
The scanner monitor stops the scanner group when the reason worker stops or the time limit expires.
The recheck supports JavaScript, TypeScript and Python, with up to four files and eight occurrences.
Kit verifies the specific preceding comment using the pinned scanner's parser. It exports the comment's file, line and rule without publishing its text.
`reasonEvidence.scope` identifies the retained recheck. Its result applies only to that run.
Every reported mark and its finding retain their existing authority and severity. Unsupported, read-only or incomplete proof leaves the reason unverified.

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
