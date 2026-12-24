---
name: triage
description: "Security-triage a dependency before installing it: an npm or PyPI package, a Docker Hub image, a GitHub repository or an agent skill. Use before adding, installing or cloning one that has not been triaged. Prints TRIAGE PASSED, or the critical issues that withhold it."
allowed-tools: Bash
---

# Triage

Deterministic, zero-LLM pre-install security evaluation. kit shells to
`scripts/triage.py` from its watertight install gate; only an explicit
`TRIAGE PASSED` lets an install proceed.

## Run

```
python3 scripts/triage.py <type> <target>
```

| type | target | checks |
| --- | --- | --- |
| `npm` | package name | existence, deprecation, age, maintainer count, OSV advisories for the triaged version |
| `pip` | package name | existence, yanked, age, license, OSV advisories for the triaged version |
| `repo` | `owner/repo` or a GitHub URL | archived/disabled, maintenance, license (none, or custom/unrecognised), age; metadata only, nothing is fetched (see `--then-scan` below) |
| `docker` | image on Docker Hub (`nginx:1.27`, `docker.io/library/nginx:1.27`, `index.docker.io/…`) | existence, freshness, publisher; an image on any other registry (`ghcr.io/…`, `quay.io/…`, `host:port/…`, `localhost/…`) is CRITICAL "not on Docker Hub; registry <host> is not checked", fail closed |
| `skill` | path or name | validate a local `SKILL.md` (frontmatter, no secrets), else repo-check; a skill directory also gets an image ledger: each image its compose files, lock files and `docker run` lines pull, as digest-pinned, tag only, `latest` or variable |
| `tools` | (none) | list available checks |

## Output contract

- Prints `Health score: N/100`, `Critical issues: N`, `Warnings: N`.
- Prints `TRIAGE PASSED` when there are **zero critical issues**; warnings are
  surfaced and scored but do not, by themselves, withhold a pass (criticals do). A
  `Verdict basis:` line above the verdict says so, since warnings alone can score 0/100.
- In a skill or plugin, code a harness can run (`.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`,
  `.py`, `.sh`, `.bash`, `.ps1`, `.rb`, `.pl`, or a file a hook or MCP server command names) that
  kit did not read (over 1 MB, a symlink, not UTF-8 text) is a CRITICAL ("cannot verify").
- **Fail-closed:** if a registry cannot be reached (offline, timeout, HTTP error)
  that is a CRITICAL ("cannot verify"), so the pass is withheld and kit blocks the
  install. Set `GITHUB_TOKEN` to avoid GitHub rate limits on `repo` checks.

## `kit triage repo --then-scan`

The metadata triage never fetches the repo. `kit triage repo <target> --then-scan` is the one
explicit exception: after the metadata triage passes (and only then), kit shallow-clones the repo
into a fresh temp dir with hooks off (`-c core.hooksPath=/dev/null`, a clone without a checkout, then a
checkout, `GIT_TERMINAL_PROMPT=0`), renames the repo's own kit and scanner control files with an
`.untrusted` suffix, runs `kit scan --strict` on the files, deletes the clone, and writes a receipt
to `.kit/triage-scans/`. It never installs, builds or runs anything from the repo. This skill's
script itself still fetches nothing.

## Scope

`allowed-tools: Bash` — the whole skill is one subprocess call to
`scripts/triage.py`. It reads no files through the agent (the script opens what it
needs itself), fetches nothing through the agent, and writes nothing.
`allowed-tools` pre-approves: Bash runs without a prompt during the turn that
invokes this skill. It does not restrict the skill to Bash; other tools stay
callable under the session's permission rules.

## Rules

- Stdlib only (urllib). No third-party deps, no network calls other than the
  target registry/API. No LLM, no randomness: same input + same upstream state
  yields the same verdict.
- Keep new checks deterministic and offline-degrading (a check that cannot run is
  a critical, never a silent pass).
