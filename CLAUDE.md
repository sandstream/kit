<!-- BEGIN kit (managed block — edit outside the markers, not inside) -->

## kit

This repo is managed by [kit](https://github.com/sandstream/kit) (env, secrets, security gates). Hooks enforce the hard rules; what you need to know:

- If `kit` is missing (fresh clone/machine): `npm i -g sandstream-kit`, then continue below.
- Start: `kit check` — on `fail`, run `kit fix`, then re-check.
- Prior decisions: `kit memory search "<query>"` (cross-session, cross-agent).
- Secrets: `kit secrets` (vault-backed); placeholders go in `.env.example`, never write a secret value into `.env*` yourself.
- Deploy env: `[deploy]` declares required platform key names; `kit check --category deploy` diffs remote names without reading values.
- Deps the install gate hasn't covered (git repos, URLs, vendored code): `kit triage repo <target>` first.
- After a batch of edits: `kit check --category security`; halt and surface findings on `fail`.
- Local services you start (containers, Supabase, dev servers): `kit services add <name> --kind <k> --ref <r>` right after, `kit services stop <name>` when done.
- Everything else: `kit --help` — the commands are self-documenting.
- This block is kit's text, and `kit agent-config` writes it back. Put the project's own rules outside it.

<!-- END kit -->

## Goals: read `GOALS.md` before you choose work

[`GOALS.md`](GOALS.md) says what success is for kit now, how it is measured, and what waits until the
trial ends. Weigh an idea against it before you build. The goals are the owner's: propose a change to
them, never make one as part of other work.

## You are on Linux; kit also runs on macOS and Windows

Agent sessions on this repo usually run in a Linux container, so local tests prove Linux only.
kit ships to macOS and Windows too. Before committing code that touches the filesystem, processes,
paths, shells or permissions, check it against all three:

- **Paths:** use `node:path` (`join`, `resolve`, `sep`); never build paths with `/` or compare
  them as strings. Windows is case-insensitive and uses `\`; macOS is usually case-insensitive
  and `/tmp` is a symlink to `/private/tmp`, so compare `realpath`s.
- **Processes and shells:** no `bash`, `grep -P`, `sed -i` or POSIX-only signals in code that runs
  on users' machines. On Windows, `spawn` needs `shell` or a `.cmd` shim for npm-style tools.
  Process groups and `SIGKILL` behave differently there.
- **Files:** Windows refuses to delete or rename an open file. `chmod` modes and symlinks mostly
  do not apply there (use `src/utils/secure-perms.ts`). File ids (`ino`) need `bigint` stats
  (`src/utils/same-file.ts`); `src/file-identity-discipline.test.ts` fails any other `ino` comparison.
- **Tests:** a test that only makes sense on POSIX skips on `win32` and says why; it is never
  deleted to make a shard green.

CI runs Linux and Windows (`.github/workflows/windows.yml`, eight shards plus `windows-native`).
macOS runs only the darwin-specific tests that `.github/workflows/macos.yml` lists: nightly, and on
changes to the paths it names. Any other macOS behaviour is unverified until someone runs it on a
Mac, so say so in the PR instead of claiming it works.

## Scanner bumps take their version from the upstream watch

The weekly upstream watch makes scanner bumps itself, and that is the normal path: `.github/workflows/upstream-watch.yml`
runs `node scripts/upstream-watch.mjs --apply`, which moves every scanner pin whose `newest outside the 14-day cooling
period` is newer (`.kit.toml`, `mise.toml`, the workflows' `pip` installs, `contracts/upstream-watch.json`, the prose
that names the version), records the feed's publish time, writes one `changes/scanner-bumps-<date>.md`, and opens or
updates ONE pull request from the bot branch `upstream/scanner-bumps` (`scripts/upstream-bump-pr.mjs`, as a GitHub App).
The owner merges it. Do not push to that branch: it is rebuilt from `main` every week. A bump it cannot do blind (a
checksum, vendored rule data, a major step, a re-measurement; `NOT_AUTOMATIC` in `src/upstream-bump.ts`) is listed in
its output and left to a person.

The same workflow runs on the other days for advisories only: it asks OSV about each pinned scanner. When OSV lists one
and the first release that fixes it is still cooling, that release goes into the same bot pull request with an OSV
waiver (`src/upstream-advisory-bump.ts`); a fix the bot cannot make blind is named in the `upstream-drift` issue.

A manual bump takes its version from the same report (`node scripts/upstream-watch.mjs`, the row's
`newest outside the 14-day cooling period`), records its publish time with `--record-pins`, and is pushed on the
predictable branch `upstream/<tool>-<version>`, so two sessions bumping the same tool meet on one branch instead of
opening two PRs; `src/scanner-pin-cooling.test.ts` fails CI on a pin still inside its cooling period.

## Changelog entries are fragments

Do not edit `CHANGELOG.md` in a pull request. Add `changes/<name>.md` with the entry under its
`### Added` / `### Fixed` / … heading, exactly as it should appear under `## [Unreleased]`
([`changes/README.md`](./changes/README.md)). Fragments never conflict; edits to the shared
`[Unreleased]` lines conflict with every other open branch on each merge.

## Never `git stash` in a shared repo

Several agents work here at once, each in its own worktree, and `refs/stash` is shared by every
worktree of the repository: one agent's `git stash pop` can apply another agent's stash and
swap changes between two sessions. Do not use `git stash`. To show a test failing on main, copy
the file aside and restore it with `git show origin/main:<path> > <path>`, or use a separate worktree.

## Before you push

CI runs its steps in order and stops at the first red one, so a push shows one failure at a
time. Run the whole local gate first:

```
node scripts/prepush.mjs
```

It checks, in one pass: that the installed tools match `package-lock.json` (a stale `prettier` gave a
false green format check), that the branch is current with `origin/main` (CI tests the merge), build,
format, lint, `kit review --enforce` over **all** stages, the tests of the changed files, that every
new source file has a test (CI's coverage gate, which `kit review` does not run), `kit self-audit` (CI's self-audit job, which also fails on rules `kit review` does not run, such as an export no other file names), Semgrep at the
version and with the rule packs `.github/workflows/security.yml` names, and that neither the branch's
commit messages (`origin/main..HEAD`) nor the PR text hold a session URL. The PR is looked up over REST
(`gh api`); a lookup that fails shows `!`, not a pass. A Semgrep of another version does not run: the line shows `!` and `--strict` fails it. It lists every problem, then exits non-zero if there is one.

`--allow "<check name>"` names a `kit review` check that fails for a reason outside your change, for
example `enforcement gate liveness` in a worktree. It must be the exact name, and it is printed.

## The owner merges protected and wide changes

An agent opens the pull request; it does not merge it. A change that touches a protected path
(`.github/kit-protected-paths.json`) or a module imported by many others (the review gate's wide
lane) is merged by the owner, a person. The owner chose this session rule on 2026-11-17 instead of
giving agent sessions their own non-admin GitHub identity (kit-research
`spec-driven-human-holds-the-keys-vs-kit`). Two things hold it today:

- The review gate (`scripts/agent-review-gate.mjs`) comments "not approved" and approves nothing
  when a changed file is in a protected class (`src/review-protected-paths.ts`) or a changed module
  has `WIDE_IMPORTERS` or more importers (`src/review-protected-paths-wide.ts`).
- `gate-bash` refuses every `gh pr merge`, and the same merge through `gh api`
  (`src/gh-token-actions.ts`, kit#1148).

**The gap.** The ruleset "main: PR + green CI" lets the admin role bypass it in `pull_request`
mode, and an agent session that holds the owner's token acts as that admin. An agent that reaches
GitHub some way `gate-bash` does not see is held only by this rule, with a person acting as admin
as the backstop. Removing the bypass is a repository setting for the owner, not a code change.

## Public artifacts — issue, PR & commit hygiene

`sandstream/kit` is a **public** repository. When opening issues or PRs or writing commits here:

- **Never put an agent session URL in an issue or PR body, or in a commit message**: a
  `claude.ai/code/session_…` link, or a link to another agent's session or task. It is internal
  session metadata, not useful to readers, and it clutters the public record. The only footer is the tool's generic line with no session
  link, such as `🤖 Generated with [Claude Code](https://claude.com/claude-code)`; the only
  commit trailer is `Co-Authored-By:` (no `Claude-Session:` line). CI (`pr-hygiene.yml`) checks
  the PR text and the PR's commits; commits already on `main` stay as they are.
- **A pull request that changes a protected path opens with four lines**, before anything else:
  `**For users:**`, `**Risk:**`, `**Not verified:**`, `**Judgement call:**`. The owner decides from
  them. One that changes a `gate-bash` module (`src/install-gate*`, `src/gate-self-*`,
  `src/gate-bash-*`) also adds a row to `contracts/gate-bypass-ledger.tsv`, or says why not on a
  line `**No ledger row:** <why>`.
- **A gap in one of kit's own gates is fixed first and described after the merge.** Until the fix
  is merged, no issue, comment or research note names the command that gets through. The fixing
  pull request is the first public text about it.
- No internal session IDs, private dashboard/console links, or paths under
  another customer's project in public bodies.
- Findings that could be a real security leak in a named third-party repo go to
  a private security channel, never a public kit issue.

## Architecture decisions are a gate, and `kit check` does not run it

`docs/adr` holds the ADRs; `kit adr list` prints each one and how it is held. The four
accepted-and-enforced ones carry a `kit-enforce` block, which makes them five deterministic
rules — not prose:

- **ADR-0001** no model-client import anywhere in `src/**` (the zero-LLM core).
- **ADR-0002** no new runtime dependency from the forbidden list — stdlib otherwise.
  The _floor itself_ (exactly two runtime deps, all pinned) is **not** expressible in the
  `kit-enforce` grammar and is enforced by `src/dependency-floor.test.ts`; the ADR says why.
- **ADR-0003** the check path imports no coverage-framework mappings.
- **ADR-0006** `src/utils/**` imports nothing from the repo.

The rest are accepted but carry no `kit-enforce` block — ADR-0004 (workflow skills live
above kit), ADR-0005 (browser substrate), **ADR-0007** (kit may measure model + kit
residual risk, but owns only the rig — the frozen input, ingest schema, deterministic
adjudication and receipts — never the judgement), ADR-0008 (service passkeys and tokens
have separate owners), ADR-0009 (cloud evidence is ingested read-only; held by the tests
its `enforced_by` names), ADR-0010 (a gate may ask a person, only through the agent harness;
an unanswerable ask is a deny; accepted, held by `src/gate-ask.test.ts` and `src/gate-ask-policy.test.ts`; `[policy].ask_commands`, `[policy].admin_hosts` and preview deploys ask where the harness supports it), ADR-0012 (an action that leaves the
machine or the repository, such as egress, a push to the default branch, a forge merge, a publish or
store submission, a change to forge secrets, or moving value, is a gated action; accepted, and it
lists what each class still lets through), ADR-0014 (each area of kit has a
decision owner, and a person owns what cannot be delegated; accepted, level B starts only after its
prerequisites are built) and ADR-0013 (an answer that arrives through a terminal, the agent's stream
or a local port is not a person's answer; it extends ADR-0010 to kit's own prompts; accepted, its
enforcement is not built yet). ADR-0011 (files and secrets may live in the repo as ciphertext per
recipient, and no one may be locked out) is proposed and gates nothing until the owner accepts it.

`node dist/cli.js adr check` runs them and **fails CI hard** on a violation. `kit check`
does **not** include the ADR stage — only `kit review` (check + design + standards + adr + skill)
does. So before opening a PR that adds a dependency, moves an import, or touches
`src/check*.ts`, run `kit review`, not `kit check` alone.

Adding one of those imports is an ADR-level decision, not a code change: amend or supersede
the ADR in the same PR, or the gate will refuse the code and cite the ADR that refused it.

**When a decision does not fit the `kit-enforce` grammar, say where it lives instead of
dropping it.** Three limits are measured and will bite again: `paths` has no negation,
`forbid_pattern`/`require_pattern` match line by line, and the import extractor is
text-level (a fixture string that looks like an import counts as one). An ADR in that
position declares `enforced_by: [src/x.test.ts]` in its frontmatter — `adr list` prints it
and `adr check` fails if the file is missing. Silently declaring more than you enforce is
the failure this exists to prevent.
A block that does not fully parse (TOML error, unknown rule kind or key, missing value) fails
`adr check` for an accepted ADR, and `adr list` shows it as `enforce block invalid`.

## How each rule here is held

A mechanical rule belongs in code: a test, a lint rule, a gate or a workflow. Prose is kept for
judgement. Each rule above names what holds it; a row "held by #n (open)" waits for that pull
request, and its merge replaces it with the file that holds the rule. `src/claude-md-rules-table.test.ts` fails when a row names
a file that does not exist, the same idea as an ADR's `enforced_by`, and when a PR column says
`this PR` (it names nothing once merged) or a merged PR is still "held by #n (open)". A new rule adds
a row that names its PR by number.

| Rule | What holds it | PR |
|---|---|---|
| Weigh an idea against `GOALS.md`; only the owner changes a goal | prose: judgement | #1845 |
| Build paths with `node:path`, never with `/` | `eslint.config.js` (lint `kit-portability/slash-path`), `src/eslint-portability.test.ts` | #1294 |
| Compare paths as `realpath`s, not strings | prose: judgement (measured too imprecise to lint, #1294) | #1294 |
| No `bash`, `grep -P` or `sed -i` in user-run code | `eslint.config.js` (lint `kit-portability/posix-shell`, exact-count allowlist), `src/eslint-portability.test.ts` | #1294 |
| POSIX-only signals; open files on Windows; `chmod` and symlinks via `src/utils/secure-perms.ts` | prose: judgement | on main |
| File ids (`ino`) need `bigint` stats | `src/file-identity-discipline.test.ts` | on main |
| A POSIX-only test skips on `win32`, never deleted | prose: judgement (a deletion is a diff property, judged in review) | on main |
| Say in the PR what `.github/workflows/macos.yml` does not run on macOS | prose: judgement | on main |
| A scanner pin is outside its cooling period | `src/scanner-pin-cooling.test.ts` | on main |
| A manual scanner bump uses the branch `upstream/<tool>-<version>` | prose: judgement | on main |
| Cooled scanner bumps are applied weekly and proposed in one bot PR from `upstream/scanner-bumps`; what needs a person is skipped, not half-applied | `.github/workflows/upstream-watch.yml`, `src/upstream-bump.test.ts`, `src/upstream-bump-pr.test.ts` | #1529 |
| A pinned scanner with an advisory gets its first fix proposed the same day, only with an OSV waiver | `.github/workflows/upstream-watch.yml`, `src/upstream-advisory-bump.test.ts` | #1786 |
| Do not edit `CHANGELOG.md` in a pull request | `src/changelog-fragments.test.ts` (suite "CHANGELOG.md [Unreleased] stays empty") | #1290 |
| A changelog fragment is well-formed | `src/changelog-fragments.test.ts` | on main |
| Never `git stash` in a shared repo | `src/install-gate-stash.ts` (gate-bash refuses writing and applying forms with more than one worktree), `src/install-gate-stash.test.ts`; `src/install-gate-irreversible.ts` refuses `drop` and `clear` | #1289 |
| Run `node scripts/prepush.mjs` before you push | prose, backstopped: `.github/workflows/ci.yml` repeats each step | on main |
| Every new source file has a test | `.github/workflows/ci.yml` (test-coverage gate), `scripts/prepush.mjs` | on main |
| No session URL in a PR body or commit message | `.github/workflows/pr-hygiene.yml`, `scripts/prepush.mjs` | on main |
| A protected pull request opens with the four decision lines; a gate change adds a ledger row or says why not | `scripts/pr-decision-lines.mjs`, `.github/workflows/pr-decision-lines.yml`, `src/pr-decision-lines.test.ts` | #1782 |
| A gap in kit's own gates is described after the fix is merged | prose: judgement | #1782 |
| No session URL in an issue; no internal IDs or private links; leaks go to a private channel | prose: judgement | on main |
| Accepted ADRs with a `kit-enforce` block or `enforced_by` | `node dist/cli.js adr check` in `.github/workflows/ci.yml`, `src/dependency-floor.test.ts` | on main |
| A new suppression comment (`nosemgrep`, `eslint-disable`, `kit-allowlist`) is counted | `src/standards-suppressions.ts` (frozen in `.kit-baseline.json` `suppression_metrics`), `src/standards-suppressions.test.ts` | #1291 |
| The owner merges protected and wide changes; an agent does not merge | `scripts/agent-review-gate.mjs` ("not approved" for `src/review-protected-paths.ts` and `src/review-protected-paths-wide.ts`), `src/gh-token-actions.ts` (gate-bash refuses `gh pr merge`), `src/gh-token-actions.test.ts`; the ruleset admin bypass is a setting for the owner | #1308 |
| This table names only files that exist | `src/claude-md-rules-table.test.ts` | #1295 |
| This table's PR column names a PR by number, never `this PR`; a merged PR is not "held by #n (open)" | `src/claude-md-rules-table.test.ts` | #1332 |
