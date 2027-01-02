# Fast gate startup: make the per-tool-call gates start fast in TypeScript

> Steps use checkbox (`- [ ]`) syntax for tracking. Each phase lands as its own PR with green
> CI (Linux and Windows) before the next starts.

Status: IN PROGRESS. Phases 1, 2, and 3 are built (slim entry `dist/gate.js`, compile cache,
differential test, hook wiring for the managed wrapper and the `node … gate.js` hook form, and the
packed-tarball gate CI job on Linux and Windows in #1889); Phases 4–5 are open (#1891 added the
Windows benchmark dispatch and recorded macOS timings). See "Measured after Phases 1–2" below.

**Goal:** Cut the start-up cost of `kit gate-bash`, `kit gate-env` and `kit gate-egress`, the hooks
that run on every agent tool call. Change no gate decision and keep every deny path fail-closed.

**Why:** research in `sandstream/kit-research/docs/research/kit-rust-rewrite-vs-kit.md` (#233),
measured on kit 7.6.0 (`abb3e592`), Linux, median of 40 runs:

| Variant | gate-bash | gate-env |
| --- | --- | --- |
| today, through `dist/cli.js` (loads 682 modules) | 350–400 ms | 350–400 ms |
| same handler without `cli.js` | 119 ms | 57 ms |
| plus Node's compile cache | 92 ms | 50 ms |
| plus a V8 startup snapshot of a gate-only bundle | 68 ms | 45 ms |
| native floor (trivial Rust/Go program) | 2.4 ms | 2.4 ms |

Of 386 ms, about 21 ms is kit's own work; the rest is loading `cli.js`. The owner decided on
2026-11-26: **no Rust rewrite**; do the TypeScript work below. A native gate is reconsidered only
under the criteria in Phase 5.

## Rules for whoever implements this (Codex or Claude)

- Read `CLAUDE.md` / `AGENTS.md` first; follow its cross-platform, changelog-fragment and prepush rules.
- **Fail closed.** Any fault before a gate decision ends in **exit 2** with a deny the harness reads.
  Exit 1 is *allow* for Claude Code PreToolUse. A test proves this for every new entry point.
- **No behaviour change.** The deny/allow verdict and message for every payload in the existing gate
  tests must be identical before and after. Add a differential test that runs the same payloads
  through `cli.js` and the new entry and compares exit code and output.
- ADR-0001 (no model client), ADR-0002 (no new runtime dependency), ADR-0006 (`src/utils/**`
  imports nothing from the repo). Run `node dist/cli.js adr check`.
- Protected paths (`.github/kit-protected-paths.json`): `src/commands/gate.ts`, `src/agent-config.ts`,
  `src/install-gate*`, `src/opencode-gate*` and others. A PR that touches them is the owner's to
  merge; keep the unprotected part in its own PR where possible.
- CCN ≤ 15, functions ≤ 80 lines, files under their frozen size (`.kit-baseline.json`
  `size_metrics`), and **no test `describe` block over 80 lines**: main went red twice on that.
- Never skip hooks; never `git stash`; commit messages end with only the `Co-Authored-By` line for
  the agent that wrote them, with **no session URL** (CI checks commit messages).
- Windows: no shell, `node:path` everywhere, `.cmd` shims handled (see `src/utils/win-npm-shim.ts`).
  macOS is unverified by CI; say so in each PR.

## Phase 0 — prerequisite

- [x] The fail-open fix for the gate's catch (research error E3: `runGateFailClosed` loads `node:fs`
  dynamically on its deny path, so a module-load fault exits 1) is merged. Its PR is open from the
  Claude session as `…-protected-gate-deny-failclosed`. Build on it, not around it.
- [x] The lazy `node:sqlite` load (research error E1) is merged (`…-lazy-sqlite`). Observed: an
  allowed gate call loads no `node:sqlite`; a deny still does, through the audit write.

## Phase 1 — a slim gate entry (protected)

- [x] Add `src/gate.ts` → `dist/gate.js` (dispatcher in `src/gate-run.ts`): parses `gate-bash|gate-env|gate-egress`, reads
  stdin, calls the same handlers `src/commands/gate.ts` uses, and never imports `src/cli.ts`.
- [x] `kit gate-bash`, `kit gate-env` and `kit gate-egress` through `cli.js` keeps working and delegates to the same handler (one code path).
- [ ] Wire the hooks to the slim entry (partly done, see below): `kit agent-config` (`src/agent-config.ts`), the portable
  gate entries, the `~/.kit/bin/kit` wrapper and the Codex/Cursor/Droid/… gate files kit writes.
  Old hook entries pointing at `kit gate-bash` and the other gate verbs keep working.
- [x] A test that fails if `dist/gate.js` statically reaches `cli.js`, `node:sqlite` or `zod`
  (walk the import graph of the built file).
- [x] The differential test (Rules) plus a fail-closed test that breaks a module load in the slim entry.
- [x] `scripts/bench-gates.mjs`: median and p95 over N runs for both entries; prints, never gates CI.

Done in Phases 1–2: the hook command kit writes for a gate verb (`kitSubcommandInvocation`, which
`kit agent-config` and every harness installer use) names `node …/dist/gate.js` instead of
`…/dist/cli.js`, and the `~/.kit/bin/kit` wrapper sends the gate verbs to `gate.js` (falling back
to `cli.js` when `gate.js` is missing). Hooks that name `cli.js` are still recognised as kit's and
keep working. Not done: the Windows `kit.cmd` companion shim still runs `cli.js` for every verb
(native Windows gate hooks do not use it; they name `node gate.js` directly), the portable
`sh -c` line reaches `gate.js` only through the wrapper (with `kit` from `PATH` it runs `cli.js`),
and `kitGateArgv` in `src/agent-config.ts` (the self-test probe) still runs `cli.js`.

The CLI's pre-handler steps (usage and flag refusal, read-only flag, project policy, read-only
floor) moved from `cli.ts` to `src/cli-policy.ts`, which both entries call, so there is one code
path. `gate.js` loads `config.js` (and with it zod) only when a `.kit.toml` exists. Measured
module loads, one allowed call: `gate-bash` 775 kit modules through `cli.js`, 116 through
`gate.js`; `gate-env` 746 and 43. What `gate-bash` still loads is the install gate's own graph
(it loads zod dynamically), which the next step can trim.

## Phase 2 — Node compile cache

- [x] Enable `module.enableCompileCache()` in the slim entry only, with the cache under kit's
  per-user state dir. A missing, corrupt or unwritable cache must never change a verdict or fail
  the gate (test: a read-only cache dir and a garbage cache file).

Done: `src/gate.ts` calls `module.enableCompileCache(~/.kit/cache/node-compile)` before it loads
any kit module, when the running Node has the call (22.1 and later; `engines` allows 22.0, where
the gate runs without a cache), and ignores any error. `NODE_DISABLE_COMPILE_CACHE=1` turns it
off. `src/gate.test.ts` covers a corrupt cache (every cache file overwritten) and a cache path
that is a file, and compares both to a run with the cache off.

### Measured after Phases 1–2

`node scripts/bench-gates.mjs --runs 30 --warmup 3`, Node v22.23.5, Linux x64, a 4-core Intel Xeon
2.1 GHz container that other jobs were loading (load average 29–44 during the run), so the
absolute numbers are 3–4x the research machine's; the entries run interleaved, so each saw the
same load. One allowed call per gate (`gate-fs`: a Read, since a Write without a signed scope is
always refused). Milliseconds:

| Gate | `cli.js` median / p95 | `gate.js`, no cache | `gate.js` with cache |
| --- | --- | --- | --- |
| gate-bash | 1828 / 2320 | 567 / 815 | 478 / 717 |
| gate-env | 1568 / 1954 | 401 / 597 | 381 / 483 |
| gate-egress | 1282 / 1625 | 384 / 536 | 310 / 424 |
| gate-fs | 1178 / 1421 | 178 / 297 | 171 / 300 |
| gate-limits | 1320 / 1686 | 389 / 480 | 310 / 463 |

On the same machine, `node -e 0` took 60–170 ms. The Phase 5 thresholds cannot be judged from
these numbers: rerun the script on an idle machine (and on Windows, Phase 4) before deciding.

Measured on macOS arm64 (Node v26.15.0, `node scripts/bench-gates.mjs --runs 20 --warmup 3`, 2026-12-31):

| Gate | `cli.js` median / p95 | `gate.js`, no cache | `gate.js` with cache |
| --- | --- | --- | --- |
| gate-bash | 261.8 / 321.7 | 124.7 / 147.9 | 139.4 / 187.6 |
| gate-env | 271.8 / 297.5 | 125.0 / 140.1 | 136.6 / 191.8 |
| gate-egress | 264.7 / 321.5 | 115.2 / 126.3 | 102.0 / 118.7 |
| gate-fs | 254.1 / 280.7 | 40.4 / 44.5 | 38.0 / 49.8 |
| gate-limits | 266.2 / 330.1 | 81.1 / 104.0 | 75.0 / 151.4 |
| gate-mcp | 255.9 / 433.0 | 65.9 / 128.2 | 60.7 / 67.0 |

`gate.js` is 2x to 6.5x faster than `cli.js`. On macOS arm64 Node 26, `gate-bash` and `gate-env`
were slightly slower with the compile cache enabled (p95 187.6 ms / 191.8 ms vs 147.9 ms / 140.1 ms
without cache), while `gate-egress`, `gate-fs`, `gate-limits`, and `gate-mcp` were faster.

## Phase 3 — ship what is tested (done, #1889)

- [x] A CI job (Linux and Windows) that runs `npm pack`, installs the tarball into a temp prefix,
  and runs every gate deny case through the **installed** binary and the wired hook command.
  Research gap G3: naive single-binary builds failed open in 2 of 3 tries; nothing tested what ships.
  Done in #1889 (`.github/workflows/ci.yml` `packed-gates` matrix over `ubuntu-latest` and
  `windows-latest`, `scripts/verify-packed-gates.mjs`, `src/verify-packed-gates.test.ts`).

## Phase 4 — measure on Windows (done, run `53251758324`)

- [x] Run `scripts/bench-gates.mjs` on the Windows runner and record the numbers in this plan.

Measured on GitHub Actions `windows-latest` (`win32/x64`, Node v26.15.1,
`node scripts/bench-gates.mjs --runs 20 --warmup 3`, workflow run `53251758324`, 2027-01-02):

| Gate | `cli.js` median / p95 | `gate.js`, no cache | `gate.js` with cache |
| --- | --- | --- | --- |
| gate-bash | 434.3 / 475.2 | 212.4 / 238.2 | 190.2 / 217.4 |
| gate-env | 427.8 / 456.2 | 197.8 / 209.2 | 170.1 / 198.6 |
| gate-egress | 417.2 / 426.0 | 184.8 / 203.8 | 158.1 / 172.1 |
| gate-fs | 395.9 / 414.4 | 62.8 / 68.4 | 60.5 / 65.7 |
| gate-limits | 402.7 / 458.4 | 129.1 / 134.1 | 114.0 / 119.0 |
| gate-mcp | 411.1 / 428.4 | 105.7 / 115.0 | 93.8 / 103.6 |

Every gate on Windows is **under the 300 ms p95 threshold** from Phase 5 (worst is `gate-bash` at
217.4 ms p95, vs 475.2 ms through `cli.js`), and Node's compile cache improved every gate by
10-32 ms p95 on Windows.

## Phase 5 — decide on the next step (owner)

- [ ] If gate p95 is still **over 150 ms on Linux or 300 ms on Windows** after Phases 1–2: build a
  V8 startup snapshot of the gate bundle.
- [ ] If still over after that, or a harness sets a per-call budget under ~2 s: a native gate for
  **non-install** commands only, with the differential test as its contract. Otherwise stop here.

## Not in scope

- A Rust (or Go) rewrite of kit: 2.7–7.1 engineer-years, 70–150 crates against kit's 2 runtime
  packages, and 95 % of the 1,250 test files are white-box (research, measured).
- Single-binary distribution (Node SEA, Bun, Deno): breaks 28 install-relative file reads and 15
  Node re-spawns (research gap G2). Separate plan if ever wanted.
