# CLI Stability

kit froze its public command surface in 2.0 and keeps that promise _enforced_ in every major since,
not merely asserted. Every top-level command carries a stability tier, and a
committed golden snapshot of the surface fails CI when it drifts without an
explicit acknowledgement.

This document covers the per-command tiers and the deprecation policy. For the
wider versioning strategy (semver, plugin compatibility, LTS) see
[API_STABILITY_AND_VERSIONING.md](./API_STABILITY_AND_VERSIONING.md).

## Tiers

Each top-level command has a tier in `COMMAND_TIERS` (in `src/cli.ts`), keyed by
the same name as the dispatch table (`COMMANDS`) and the help table
(`COMMAND_HELP`). `command-surface.test.ts` enforces three-way parity: every
command has a tier _and_ a help entry, so the surface can never silently drift.

| Tier           | Promise                                                                                                                                                 | Breaking change allowed in |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `stable`       | Covered by the current major's compatibility promise (7.x). The command keeps working with the same name and core behavior across the whole major line. | MAJOR only (8.0)           |
| `experimental` | Shipped, but the shape (flags, output, subcommands) may change across MINOR versions. Use with that caveat.                                             | MINOR                      |
| `deprecated`   | Slated for removal in a future MAJOR. Still runs, but prints a deprecation warning to stderr on every invocation.                                       | removed in next MAJOR      |

### Current tiers

53 commands are `stable` and 42 are `experimental`: `access`, `adr`, `agent-plugins`, `agent-text`, `bootstrap`, `broker`,
`browser`, `consult`, `coverage`, `decisions`, `gate-bash`, `gate-egress`, `gate-env`, `gate-fs`, `gate-limits`,
`gate-mcp`, `gate-test`, `guard`, `guard-observe`, `identity`, `insight`, `map`, `mod`, `monkey-test`, `owner`, `panic`,
`policy`, `posture`, `pr-worker`, `profile`, `proof`, `prove-fix`, `rig`, `scope`, `services`, `skill`, `slopsquat`, `team`, `tools`,
`upstream`, `waiting` and `worktree-gates`. `kit <cmd> --help`
marks an experimental command.

The authoritative, machine-readable list lives in
[`contracts/public-surface.json`](../contracts/public-surface.json) under
`commands`.

kit also publishes its command surface as an [OpenCLI](https://opencli.org)
document — [`contracts/kit.opencli.json`](../contracts/kit.opencli.json) — generated
from the same `COMMAND_REGISTRY` source of truth (`scripts/gen-opencli.mjs`, drift-tested
by `opencli.test.ts`). It's an "OpenAPI for CLIs" description so an external agent or tool
can learn kit's commands without scraping `--help`; each command carries `x-kit-stability`
and `x-kit-mcp`. Each command also carries `x-kit-args-modeled: true` plus
`x-kit-accepted-flags`, the dispatch-level long-flag allowlist generated from
`src/flag-surface.ts` and kit's global flags. A subcommand accepts exactly its parent's flags
(kit checks flags per top-level command), so it carries `x-kit-flags-inherited: true` instead of
repeating the list. Standard OpenCLI `args` / `flags`
objects are still omitted because kit does not yet model positional args or flag
type/arity/choice metadata; absent standard args/flags must not be read as "takes
none". Treated as an output format, not a dependency — the spec is pre-1.0.

## Stable command promise

For a `stable` command, across the whole current major line kit will not:

- remove or rename the command,
- remove a documented subcommand,
- change exit-code semantics (0 = success, non-zero = failure/refusal), or
- break the documented machine-readable (`--json`) output in an incompatible way.

Additive changes (new flags, new subcommands, new optional `--json` fields) are
allowed in MINOR releases.

## Deprecation policy

A command is deprecated by setting its tier to `deprecated` in `COMMAND_TIERS`.
From that point:

1. The command keeps working for the rest of the current MAJOR line.
2. On every invocation it prints a warning to **stderr** (never stdout, so
   machine-readable output stays clean):

   ```
   warning: 'kit <command>' is deprecated and will be removed in a future major version. See docs/CLI_STABILITY.md.
   ```

   This is wired in `main()` via `emitDeprecationWarning()` and unit-tested in
   `command-surface.test.ts`.

3. It is removed only in the next MAJOR version, with a changelog entry and a
   migration note.

No command is currently deprecated. The mechanism is in place so that when the
first one is, the warning fires automatically.

### Behaviour changes scheduled for the next MAJOR

A default can change only in a MAJOR release. Until then the current behaviour
stays, an explicit flag spells it out so scripts can opt in before the flip, and
kit prints one notice line to **stderr** (never stdout).

| Change in 8.0 | 7.x today | Opt in now |
| --- | --- | --- |
| `kit secrets` stops writing `.env.local` unless given `--write-env-file`; `kit run` injects `[secrets.keys]` by default | `kit secrets` writes `.env.local`, and without `--write-env-file` prints `` kit: kit 8 will stop writing .env.local by default; run `kit run --inject -- <cmd>` to pass secrets to one process, or pass `--write-env-file` to keep the file. `` | `kit run --inject -- <cmd>` (MCP `kit_run` `inject: true`), or `kit secrets --write-env-file` to keep the file after 8.0 |

Migration: run your dev server through kit so it gets the values in its
environment, `kit run --inject -- next dev`, `kit run --inject -- vite`,
`kit run --inject -- npm test`. Next.js and Vite take `process.env` ahead of
`.env.local`, so nothing else changes. A tool that reads only the file keeps
working when `kit secrets` is given `--write-env-file`. Then delete the old
`.env.local`: every read of it was invisible to kit and to your vault's audit
log. Design and consumer list: `docs/plans/2026-11-27-secrets-exec-inject.md`.

## How the freeze is enforced

`scripts/gen-public-surface.mjs` emits a deterministic JSON snapshot of the
public surface (command names + tiers, help keys, config schema version + known
sections, adapter-sdk exports + version, MCP tool names, exit codes) to
`contracts/public-surface.json`. `public-surface.test.ts` regenerates the surface
and diffs it against the committed file.

If you change the surface intentionally:

1. Review the diff the failing test prints.
2. Run `npm run build && node scripts/gen-public-surface.mjs` to regenerate.
3. Commit the updated `contracts/public-surface.json`.
4. If the change removes or renames a `stable` contract, add a **BREAKING** note
   to the changelog/PR (it is only allowed in a MAJOR release).
