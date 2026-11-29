# Semgrep gate

How the required SAST job in `.github/workflows/security.yml` scans and what a green result does and does not prove.

The required SAST job runs Semgrep 1.184.0 with `p/security-audit`,
`p/owasp-top-ten`, `p/typescript`, and `p/nodejs`. Registry rule packs can
change independently of the pinned scanner version. The job scans each pack
separately. Each scan must report at least one rule and one scanned file.

The job runs `scripts/run-semgrep.py` with `--strict`, `--disable-nosem`,
`--no-rewrite-rule-ids`, `--error`, `--verbose`, and `--time`. The runner starts with all
findings. It fails on findings without a verified exception, scanner errors,
incomplete output, partial parse errors, or unexpected skipped targets. A target
that Semgrep skips for exceeding 1,000,000 bytes fails the job.
The scan permits skips from `.semgrepignore` and Git ignore rules. Semgrep may
omit ignored files, symbolic links, and unsupported file types from its report
entirely. Individual rules can also exclude paths without reporting a skip. A
green result does not prove coverage for those files or unsupported languages.
A source exception needs one standalone comment immediately above the finding.
Use `nosemgrep: <full-rule-id> -- <reason>` with the language's comment prefix.
Write at least eight characters of reason text. The runner checks the scanner's
SARIF mark against the finding's rule, file and position. It then checks the comment
with Semgrep's syntax parser and logs each accepted reason with its finding.
The runner checks marked, tracked JavaScript, TypeScript and Python sources.
If a source changes during the scan, the runner leaves its finding active.
The runner uses `scripts/semgrep_gate_reasons.py` to capture marked sources before
the scan. After the scan, that module passes unchanged snapshots to
`scripts/verify-semgrep-gate-reasons.mjs` to check the source comments.

Run the scan from the Git repository root with `.` as its target. Before Semgrep
starts, the job checks every tracked file and each parent path without following
symbolic links. It checks again after the scan. Missing tracked regular files and
local type changes fail the first check, including changes under ignored paths. The checks
do not protect against another process changing paths during the scan. The job
also checks tracked links
and submodules in the Git index. It does not fetch submodules. An indexed link
or submodule passes only when Semgrep reports it as ignored. Git errors and
unresolved index conflicts fail the job. A legitimate link or submodule that
Semgrep does not report as ignored requires a verifiable explicit exception. An
ignored link or submodule is not scanned.
Before each scan, the job checks ignore files without following symbolic links.
It rejects linked or special `.semgrepignore` and `.gitignore` files, even in ignored directories.
It also rejects active `:include` directives in `.semgrepignore` files.
Use regular ignore patterns instead. Comments may mention `:include`.
The job fails if it cannot inspect a directory.
Git can also read local excludes from its metadata or `core.excludesFile`.
The job does not validate those files. They can exclude untracked files.
Registry or installation failures also fail the job. The security gate requires
the SAST job to succeed.

The scan runs locally. It fetches rule packs from the Semgrep Registry with
metrics disabled. The registry still receives the requests and network metadata.
The runner removes Semgrep, SonarCloud, and GitHub token variables before it
starts the scanner. It also gives Semgrep a temporary settings file, so the
scanner cannot use a saved Semgrep token. Scanner findings and errors can include
source snippets in job logs. Review log access before adding sensitive material
to tracked files.

On Linux or macOS, install the repository dependencies and run
`node scripts/build.mjs --prod`. Put Semgrep 1.184.0 on `PATH`.
Run `python3 scripts/test-semgrep-gate.py` to test the scanner and gate with local fixtures.
The fixtures skip on Windows because they use POSIX tools and file types.
The suite is split across `scripts/test-semgrep-gate.py` (scan results),
`scripts/test_semgrep_gate_links.py` (links, submodules, ignore files) and the shared
`scripts/semgrep_gate_fixtures.py`.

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
