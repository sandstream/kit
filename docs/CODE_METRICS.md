# Code metrics

Use this command to enforce the general code-quality gate:

```sh
kit standards --category general --enforce --json
```

The general gate measures complexity, function length, duplication, file length and suppression comments.
The default limits are CCN 15, 80 function lines, 5% duplication and 600 file lines.
CCN equals one plus the number of counted decisions.
For JavaScript and TypeScript bodies, two more rows limit nesting depth to 4 and cognitive complexity to 15.
Cognitive complexity follows the SonarSource white paper "Cognitive Complexity: A new way of measuring understandability" (G. Ann Campbell), with each nested function measured as its own body.
Nesting depth is the deepest level an `if`, loop, `switch`, `catch` or `?:` sits at in a body.
Each over-limit body is frozen like CCN, in `standards.nesting_metrics` and `standards.cognitive_metrics`, and may fall but not rise.
Set project limits in `[standards.general]`.

The `hotspots` row says where to start: the five files with the highest product of commits (six months of git, without merges and commits over 50 files) and weight of functions over a limit.
It is advice. It is never a finding, does not count in the score and fails nothing. A shallow clone is named, because older commits are missing there.

Without `--enforce`, new findings and incomplete analysis produce warnings.
With `--enforce`, either condition fails the command.
The JSON field `didNotRun` identifies incomplete evidence, including a tool that started but failed to complete.
The summary field `setupGaps` counts these cases. It does not mean that every tool was absent.
A score excludes incomplete gates. Read the gap count and verdict with the score.

## Tools and source

| Measurement | Tool | Scope |
| --- | --- | --- |
| JavaScript and TypeScript complexity | TypeScript compiler API | Complete source syntax and separate execution bodies. |
| Other supported language complexity | Lizard | Functions reported by that language parser. |
| Duplication | jscpd | Blocks reported by the configured tool version. |
| File length | scc | Files reported by the configured tool version. |
| Suppression comments | Kit (text match, no tool) | Tracked and unignored files, without prose and data formats. |

Provision TypeScript as a tool, separately from project runtime dependencies.
The supported compiler versions are 5.9.3 and 6.0.3. New generated tool configurations select 6.0.3.

```toml
[tools]
"npm:typescript" = "6.0.3"
```

Kit resolves the canonical `bin/tsc` executable and its adjacent compiler API.
Unknown versions, unresolved wrappers and unexpected API locations leave analysis unverified.
Kit does not install a compiler during a scan.

JavaScript analysis accepts `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` files.
Git projects use tracked and unignored source paths. Other projects use a filesystem inventory.
Generated and dependency directories are excluded: `node_modules`, `dist`, `build`, `out`, `.next`, `vendor`, `target`, `.git`, `coverage`, `__pycache__`, `.venv`.
Inputs have a combined 64 MiB limit. Source paths and hashes must match before and after analysis.
Unreadable inputs, invalid UTF-8, syntax errors and unresolved inventory boundaries prevent complete evidence.
Directory links in a Git inventory are refused because Git does not enumerate their target contents.

The parser runs in a child process with a private request file and a restricted environment.
It does not execute project source, resolve project imports or load project configuration.
It performs syntax analysis, not type checking or runtime verification.
Jscpd receives a private empty configuration file. Project jscpd configuration does not define this general gate.

## JavaScript complexity

The metric version is `kit-js-ccn/v1`.
Each execution body starts at CCN 1. These syntax elements add one decision:

- `if`, conditional expressions and loops.
- `catch` and each non-default `case`.
- `&&`, `||`, `??` and their assignment forms.
- Each explicit optional access or call.
- Parameter defaults and destructuring defaults.

Ordinary assignment does not add a decision.
Nested functions, class field initializers and static blocks have separate bodies.
Computed names, decorators, class heritage, enum initializers and namespace execution contribute to the containing evaluation body.
Type-only and ambient declarations contribute no runtime decisions.

Each file has a module body. Its decisions count toward complexity.
Module length does not use the function-length limit. The file-length gate applies separately.
Function length includes the signature and body, measured in physical source lines.

Calibration checks fixed parser examples. It does not establish universal parser correctness.
This JavaScript correction does not prove complete Lizard coverage for other languages.
A successful empty Lizard report alone does not prove that a nonempty project has no executable decisions.
The report reader checks the shape of a worker report: source hash, one module body, body spans, decision offsets and counts.
It does not parse the source again. A worker report that leaves out a function or its decisions passes the reader.
The worker and the reader are parts of the same program. Calibration and the parser tests guard the worker against that defect.

## Suppression comments

A suppression comment switches a check off for a line or a file: `// nosemgrep`, `// eslint-disable-next-line`, `// @ts-expect-error`, `# noqa`.
The gate counts these comments per file and per marker kind, and freezes each count in `.kit-baseline.json` under `standards.suppression_metrics`, as entries such as `src/x.ts|suppressions:eslint=2` and `src/x.ts|suppressions:semgrep=1`.
The kind is the `kind` field of each row in `SUPPRESSION_MARKERS`: one kind per scanner, so `eslint` covers every `eslint-disable` spelling.
A count may fall. A higher count of a kind, or a kind the file had no frozen count for, is a new finding: a warning by default and a failure with `--enforce`.
Swapping one kind for another at the same total is therefore a finding: a file that drops an `eslint-disable` and gains a `nosemgrep` fails.
Moving a marker inside a file, with the same kinds and counts, is not a finding.

A baseline frozen before per-kind keys holds one total per file, `src/x.ts|suppressions=3`.
The gate still reads such an entry as one total, as before, so an existing baseline does not start to fail.
A file that has any per-kind entry is read per kind.
Run `kit standards freeze` (or `kit baseline freeze`) once to rewrite the entries per kind. It freezes the current counts, so check the diff. Freezing needs the general tools (Lizard, jscpd, scc) and refuses without them.
There is no threshold. The only way to raise a count is a visible `kit standards freeze`, which changes the baseline in the same diff.
`kit standards ledger` lists every raise and lowering of a frozen value from the git history of `.kit-baseline.json`, per key, with commit, date and pull request number (`--json` for the same data).

`SUPPRESSION_MARKERS` in `src/standards-suppressions.ts` is the one list of markers:

| Scanner | Markers |
| --- | --- |
| Semgrep | `nosemgrep` |
| ESLint | `eslint-disable`, `eslint-disable-line`, `eslint-disable-next-line` |
| TypeScript | `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck` |
| Biome, Deno, Prettier | `biome-ignore`, `deno-lint-ignore`, `prettier-ignore` |
| Coverage | `c8 ignore`, `v8 ignore`, `istanbul ignore` |
| Python | `noqa`, `nosec`, `type: ignore`, `pyright: ignore`, `pylint: disable` |
| C, C++, Go | `NOLINT`, `NOLINTNEXTLINE`, `nolint` |
| Shell, Ruby | `shellcheck disable`, `rubocop:disable` |
| Infrastructure | `trivy:ignore`, `tfsec:ignore`, `checkov:skip`, `hadolint ignore` |
| Secret scanners | `gitleaks:allow`, `trufflehog:ignore` |
| Kit | `kit-ignore <rule>:`, `kit-self-audit: allow-…`, `kit-self-audit: operator-run` |

Matching is text only and the same for every language. It needs no parser and no model.
A marker counts when it starts a comment: it follows `//`, `/*`, `#`, `--`, `<!--` or the `*` of a block-comment line, with only whitespace between.
A comment that starts with a marker can chain more markers, as in `# noqa: E501  # type: ignore`, and each one counts.
A marker inside a string literal does not count. Kit tracks `"`, `'` and backtick strings on a line, and backtick and triple-quoted strings across lines, so test fixtures such as `"// nosemgrep"` are not counted.
Prose that names a marker in the middle of a comment does not count.
Files with the extensions `.md`, `.mdx`, `.markdown`, `.txt`, `.rst`, `.adoc`, `.json`, `.lock`, `.map` and `.svg` are skipped: a marker there documents a scanner and cannot switch one off.
Binary files and files over 2 MiB are skipped.

Test files count, in the same per-file ratchet. A `@ts-expect-error` or `eslint-disable` in a test silences the same scanners as in source.
A finding names how many of the new files are test files.

Known limits of the text match:

- A quote that does not open a string, such as an apostrophe in a Rust lifetime or a quote in a JavaScript regular expression literal, hides the rest of that line.
- A `#` after whitespace is read as a comment opener, also in a language where it is not one. Code after it on that line is not scanned.
- A marker on a later line of a block comment counts only when the line starts with it.
- The count does not tell whether a marker is justified. It only makes a new one visible.

The markers live in the repository, so the ratchet holds whatever agent or person wrote them.

## Reports and baselines

Nonzero tool exits, timeouts, truncated output and malformed reports leave general analysis unverified.
Kit rejects the whole Lizard report when any CSV record is invalid.
It does not convert malformed JSON or invalid numeric fields into zero findings.
When an engine measured a function in at least one file, the project is not empty.
An scc report that lists no file is then incomplete, and so is a jscpd report without a positive source count.
Kit reports file size or duplication as unverified in that case.
When every scanner returns nothing, Kit has no witness and accepts the reports as an empty project.
A scanner that omits some files, but not all, is not detected.

`kit standards freeze` and `kit baseline freeze` refuse incomplete general analysis before baseline publication.
They preserve the existing baseline file on that refusal.
Valid measured findings can still be accepted through an explicit freeze.
This refusal rule does not certify failure handling in every other standards dimension.

JavaScript baseline keys include the metric version and a body anchor: kind, name and the order among bodies of that kind and name in the file.
A change above a function does not change its key. A function with another name does not inherit the key.
A new body with the same kind and name above an accepted one moves the order, and Kit then reports the accepted one as new.
All anonymous functions in a file share one name, so a new anonymous function above an accepted one has that effect.
Older Lizard keys cannot accept new compiler measurements automatically.
Review newly exposed findings. Do not expand a baseline merely to obtain a passing result.

The CLI and MCP `kit_review` standards stage use the same gate.
For a scoped MCP check, set `stages: ["standards"]`, `category: "general"` and `enforce: true`.
That verdict applies only to the selected stage and category.
