# kit self-audit rules

`kit self-audit` runs kit against its own source. It uses no model and no network. Each rule
reads the repository text and reports what it finds. This page tells what each rule catches
and how to fix a finding.

Run `kit self-audit --list-rules` to see the rule ids, the detection class and the severity.
Run `kit self-audit --only <rule-id>` to run one rule.

Severity:

- **error**: the finding fails the run.
- **warn**: the finding shows, but the run fails only with `--fail-on-warning`.
- **info**: the finding is an inventory item. It never fails the run.

Some findings carry a rule citation. Rules with a clear CWE anchor cite the CWE. The other
rules cite the section on this page with the same id.

## R1-fail-open-ci

Severity: error. Scope: `.github/workflows/*.yml` and `*.yaml`.

The rule finds CI steps that hide a failure:

- A step with `|| true`. The step passes when its command fails. This finding fails the run.
- An `if` condition that pipes the check into a command that always exits 0, such as `tee` or
  `head`. The condition then reads the exit status of that last command, not the check. This
  finding fails the run.
- A step with `continue-on-error: true`. This finding is a warning.

To fix, remove `|| true` or `continue-on-error: true`. For a piped condition, add
`set -o pipefail` to the step, or remove the pipe. If the step must be best effort, add the
comment `# kit-self-audit: allow-continue-on-error` on the same line.

## R1b-nan-fresh

Severity: warn. Scope: TypeScript source.

The rule finds a value parsed from a timestamp that is compared to a cutoff without a check
that the value is a number. When the parse fails, the value is `NaN`. A comparison with
`NaN` is always false, so stale data can pass as fresh.

To fix, check the parsed value with `Number.isFinite()` or `!isNaN()` before the comparison.
Treat a value that is not finite as stale.

## R2-secret-argv

Severity: warn. Scope: TypeScript source.

The rule finds a function that puts a secret in the arguments of an `exec`, `execFile` or
`spawn` call, and then shows the raw error of that call. The raw error contains the
arguments, so the secret can go into logs or output. The rule looks for argument tokens such
as `--token`, `--password`, `--body`, `secret` and `api-key`.

To fix, pass the error through `safeErrorMessage()` or `redactSecrets()` before you show it
or put it in a thrown error.

## R3-state-perms

Severity: error. Scope: TypeScript source. Citation: CWE-732.

The rule finds a write to a sensitive path (`.env`, `.db`, `-wal`, `-shm`, `token`,
`secret`) without owner-only permissions. It also finds a `mkdir` of a secret directory
without `secureDir()`.

To fix, give the write `{ mode: 0o600 }` in the same call, or call `secureFile()` or
`secureDir()` in the same function. For a directory, call `secureDir()`. NTFS ignores the
mode bits of `mkdir`.

## R4-validate-before-use

Severity: warn. Scope: TypeScript source.

The rule finds a sink that uses outside input before the function validates that input. The
sinks are `npm pack`, `import()` of a variable, and a `tar` extract. The validators are
`isRegistrySpec()`, `isValidPluginName()`, `isUnsafeEntry()`, `listTarballEntries()` and
`Number.isFinite()`.

To fix, call the validator on an earlier line in the same function than the sink.

## R5-env-trust

Severity: info. Scope: TypeScript source.

The rule lists each place where a `KIT_*` environment variable makes a check skip
(`status: "skip"`). Anyone who can set the environment can turn the check off. A variable
that makes a check stricter is not listed.

To fix, make sure that each skip is intended. Remove the ones that are not.

## R6-dynamic-import

Severity: error. Scope: TypeScript source. Citation: CWE-829.

The rule finds `import()` of a variable in a function that does not do both checks below:

- validate the name, for example with `isValidPluginName()` or a `*_NAME_RE` pattern;
- contain the path, with `relative(...).startsWith("..")`.

To fix, add the missing check to the same function before the import.

## R7-output-escaping

Severity: error. Scope: TypeScript source. Citation: CWE-116.

The rule finds a function that escapes some of its CI, XML or markdown output, but writes one
line with a raw variable. The escape functions are `escapeWorkflowCmd()`, `xmlEscape()`,
`mdCell()`, `cefHeader()` and `cefExt()`.

To fix, pass the variable through the correct escape function, or assign the escaped value to
a variable first.

## R8-readonly-guard

Severity: warn. Scope: `mcp-server.ts`.

The rule reads each `kit_*` tool that the MCP server registers. A tool handler that writes
files, runs a process, makes secrets or makes directories must check read-only mode. The
rule finds a handler that has a side effect but no `isReadOnlyMode()` or `readOnlyRefusal()`
guard near its start. Tools on the read-only list (`READ_ONLY_SAFE` in `src/self-audit.ts`)
are not checked.

To fix, add the read-only guard at the start of the handler. If the tool only reads and
reports, add it to `READ_ONLY_SAFE`.

## R9-unkeyed-anchor

Severity: error. Scope: TypeScript source. Citation: CWE-345.

The rule finds a direct write to `.kit-audit.jsonl` in a function that does not use
`appendChained()`. A direct write breaks the hash chain of the audit log.

To fix, write audit entries with `appendChained()`. Write raw findings to
`.kit-findings.jsonl` (`SUPPLY_CHAIN_FINDINGS_FILE`).

## R10-toolchain-pin

Severity: info. Scope: TypeScript source. Citation: CWE-426.

The rule lists each `exec` or `spawn` of a bare command name that is not on the trusted list
(`git`, `node`, `npm`, `pnpm`, `npx`). The system finds a bare command through `PATH`, so a
different binary can run.

To fix, make sure that the command is expected. Use an absolute path or a pinned tool where
it matters.

## R11-script-paths

Severity: error. Scope: `.github/workflows/*.yml` and `*.yaml`.

The rule finds a workflow that refers to a script that does not exist. It reads file
references such as `node scripts/x.mjs` and `python3 path/to/x.py`, and `npm run` targets.
A file must exist on disk. An `npm run` target must exist in `package.json`.

To fix, correct the path or the script name in the workflow, or restore the script.

## R12-dup-source

Severity: warn. Scope: the working tree.

The rule finds copies that a file sync client (iCloud Drive, Dropbox, OneDrive) made after a
write conflict. Examples are `cli 2.ts` and a top-level `dist 2/` directory. These copies are
not committed, but tools that walk the tree can read them twice.

To fix, delete the copy.

## R13-catch-false-green

Severity: warn. Scope: TypeScript source.

The rule finds a `catch` block that hides the error and returns a success result, such as
`ok: true`, `verified: true` or `status: "pass"`. The caller then reports success for
something that failed. A `catch` that logs or throws the error is not reported.

To fix, report the failure. If the success result is intended, add the comment
`// kit-self-audit: allow-catch-success` in the `catch` block.

## R14-docs-claims

Severity: error. Scope: kit documentation.

The rule finds a document that names a command, a flag or a `.kit.toml` section that kit does
not have. The source of truth for commands and flags is `contracts/kit.opencli.json`. The
source of truth for sections is the set of known sections in `src/config.ts`.

To fix, correct the document. If you must name a command that does not exist, write the bare
verb, not the command form.

## R15-unwired-code

Severity: info. Scope: `src/`.

The rule finds code that no production code calls. It reports two kinds: code that has tests
but no production caller, and code that nothing refers to.

To fix, connect the code to its caller, or delete it. A person decides which, because a
control that is not connected can be a missing feature.

## R16-unreferenced-exports

Severity: error. Scope: `src/**/*.ts`, not tests.

The rule finds an exported `function`, `const`, `let` or `class` whose name no other file in
`src/`, `scripts/`, `packages/`, `skills/` or `bin/` contains. A test counts as a reference.
A finding in a protected path is a warning.

To fix, remove the export, or delete the code.

## R17-count-claims

Severity: error. Scope: kit documentation.

The rule finds a number in the documentation that does not match the set it counts. The sets
are the ADRs in `docs/adr`, the self-audit rules, the runtime dependencies in `package.json`
and the commands in `contracts/kit.opencli.json`.

To fix, correct the number. A line that tells history on purpose can carry the comment
`kit-self-audit: allow-count`.

## R18-junk-tests

Severity: error. Scope: test files.

The rule finds tests that pass whatever the code does:

- a test with no assertion;
- an assertion that compares a value with itself, or asserts a constant truth;
- two tests in one file with the same body.

To fix, add a real assertion, or delete the test.
