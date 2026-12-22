---
id: ADR-0014
title: Each area of kit has a decision owner, and a person owns what cannot be delegated
status: accepted
owner: person
---

# ADR-0014: each area of kit has a decision owner

## Context

On 2026-11-21 the owner said that he wants to set kit's direction, not approve each change. The
measurements from that day are in `docs/plans/2026-11-21-direction.md` (section "Delegation"):

- The last 50 merged pull requests were merged in four days, about 12 a day.
- Sorted by the files they change, about 27 need the owner and about 22 could be decided inside
  one area. One was documentation only.
- 11 of them changed the agent gates. An agent must not decide a change to the gates that limit
  agents.

One person merges every pull request today. At this rate the merge is a veto, not a review. This
ADR says who decides what, so that the person can keep the decisions that cannot be taken back and
give the others to owners.

## Decision

### 1. Areas

kit is divided into areas. Each area lists its files by path. A file prefix is not enough: about
50 files are named `check-*`, and they belong to different areas. Each source file belongs to
exactly one area.

The first areas come from the file sort of 2026-11-21 (741 source files, none left over):

| # | Area | Examples | ADRs |
| - | ---- | -------- | ---- |
| 1 | Keys, secrets and cryptography | `secrets*`, `vault*`, `keystore/`, `identity*`, `memory/backup*` | 0008, 0011 |
| 2 | Supply chain and scanning | `install*`, `triage*`, `dependency*`, `upstream*`, `scan*`, `security*` | 0002 |
| 3 | Agent gates | `agent*`, `gate*`, `hooks*`, `exec-broker/`, `escalate*` | 0004, 0010, 0012, 0013 |
| 4 | Review and architecture | `review*`, `standards*`, `adr*`, `self-audit*` | 0001, 0003, 0006 |
| 5 | Audit and evidence | `audit*`, `rig/`, `incoming-trust/` | 0007, 0009 |
| 6 | Memory and context | `memory/`, `context*`, `repomap/` | none |
| 7 | Platform | `utils/`, `config*` | 0006 |
| 8 | Command surface | `cli*`, `commands/`, `mcp*`, `adapters/` | 0005 |

The import count of 2026-11-21 changed the first sort in three places. This table already has the
changes:

- Supply chain and scanning are one area. They imported each other 23 and 25 times.
- The old core area is two areas. The platform imports nothing from an area above it. The command
  surface connects the areas and imported from them 178 times.
- Keys and audit stay two areas. The two import each other because of the signing keys of the
  audit log. Those files belong to area 1 only, so that each file is in exactly one area. They are
  level A in both areas anyway (section 2).

The exact file list is a separate pull request (see "Order of work"). It also places the files
that the first sort did not name, for example `browser*` and `services*`.

The command files stay in area 8, also when they serve one area. For example
`src/commands/memory*.ts` is in area 8, not area 6. A memory change that also changes a command is
then a change in two areas, and it is level A. This is on purpose: the CLI names, flags, exit codes
and JSON fields are a public contract (modules plan, phase 0), and the person keeps them.

### 2. Three levels of decision

| Level | Who decides | What |
| ----- | ----------- | ---- |
| A | The person, before the merge | Keys and signing, the audit log and its anchor, the agent gates, CI workflows, a new or changed dependency, gate configuration, an ADR that changes status, a release |
| B | The area owner, and the person sees a summary after the merge | A change inside one area that touches no level A path, has green CI and can be reverted |
| C | Nobody | Rerunning a flaky test. Documentation only is level B until the person moves it here |

These rules apply to every level:

- **The person is the final owner of every area.** An area without an owner agent is level A.
- **Level A is the default.** A change that is not clearly level B is level A. A change that
  touches two areas needs both owners. If one of them is the person, it is level A.
- **The author does not decide.** The owner that decides a level B change is not the agent that
  wrote it, and it acts under another identity (`P4`).
- **The agent gates are always level A.** An agent never decides a change to the gates that limit
  agents, also when the change is small.
- **One list for level A.** The paths of level A are the protected path classes that the review
  gate already reads: `.github/kit-protected-paths.json` through `src/review-protected-paths.ts`.
  This ADR adds classes to that file when it needs to. It does not keep a second list.
- **The review gate's other limits stay.** A change to a module with `WIDE_IMPORTERS` (20) or more
  importers (`src/review-protected-paths-wide.ts`), or with more than `MAX_CHANGED_LINES` (1500)
  changed lines (`src/review-gate.ts`), is level A, also inside a level B area.
- **Files outside `src/` are level A** (for example `scripts/`, `.github/` and the configuration
  files at the root), unless the area file list names them.
- **A pull request from a fork or an unknown author is level A.** `sandstream/kit` is public, so
  anyone can open a pull request.
- **No answer is a no.** An owner that does not answer in time sends the decision to the person
  (ADR-0010). Nothing passes because an owner is slow or missing.

### 3. What an owner agent is

- An owner agent works above kit (ADR-0004). It is an agent definition with its own memory
  and tools, for example `.claude/agents/<area>.md`.
- kit supplies the rig and never the judgement (ADR-0007). kit gives the owner its area's files,
  ADRs, open items and earlier decisions, without a model (ADR-0001), and records each decision as
  a receipt bound to the head commit (`P1`).
- An owner does three things for its area: it answers "may I build X here?", it decides level B
  changes, and it watches the outside world for its area (for example new advisories for area 2).
- Each owner has a deputy and a date when the person last confirmed it. `kit check` warns when the
  date is older than 90 days.
- Each trigger that starts an owner writes a receipt with a time. A missing or old receipt is a
  finding, because an owner that stopped must not look like an owner that found nothing.
- **An owner never merges.** It does not run `gh pr merge` or the forge's merge endpoint, which
  `gate-bash` refuses (ADR-0012, class 3). It signs a review receipt (`P1`) under its own
  identity (`P4`), not the person's token. A deterministic merge rule (`P3`) merges when the
  receipt is valid for the head commit and CI is green. An agent session that holds the person's
  admin token can pass the repository rules (CLAUDE.md, "The gap"), so the owner must not run with
  that token.
- **An owner reads a change, it does not act on it.** When it judges a level B change, it runs
  with no tools that write, change files or reach the network. It does not write to its own memory
  from the text of the diff. Text in a pull request is data, not an instruction (prompt injection,
  `TN3`). Today the model review in `scripts/agent-model-review.mjs` runs with no tools and can
  only refuse. An owner that can approve needs the same limits or stronger.

### 4. Start small

- Level B starts in one area only. Area 6 (memory) is the first candidate: it has no level A
  paths, and the modules plan (phase 2) will give it clear interfaces.
- Level B starts in shadow mode. The owner judges each change in its area, signs its receipt and
  writes the weekly summary, but the person still merges. Shadow mode needs neither `P3` nor
  acceptance of this ADR to start, because it decides nothing.
- Areas 1 and 3 get an owner agent that advises and watches, but they stay level A for merges.
- The other areas get an owner field and a file list only, with no agent, until there is a need.

## What this changes today

Nothing is delegated yet. Accepting this ADR (owner decision, 2026-12-11) adopts the model
(areas, three decision levels and the rules above), while level B still begins only after every
item in "What must exist before level B starts" is in place. Until then, the person merges every
pull request as before.

## What must exist before level B starts

1. This ADR is accepted.
2. The area file list exists, and a test fails when a source file has no area or two areas.
3. The merge rule that requires a review receipt (`P3`) is built. It is deferred today. Without it
   an owner's decision is advice, not a gate.
4. The summary of level B merges that the person reads each week exists.
5. The first area has run in shadow mode for at least two weeks, and the person has read its
   summaries and compared them with what the person merged.
6. A second area goes to level B only after the first area has run at level B for at least two
   weeks.

## Order of work

Each step is one pull request:

1. The area file list, with its test (no file without an area, no file in two areas).
2. An `owner:` field in ADR frontmatter. `adr check` refuses an accepted ADR without an owner.
3. A read-only `kit_consult` tool in kit's MCP server: area, files, ADRs, open items. No model.
4. Heartbeat receipts for owners, and the warning in `kit check`.
5. The first owner agent, for area 6, in shadow mode, with the weekly summary.
6. The merge rule that requires the receipt (`P3`). It is parked in the direction plan, and the
   person must take it out of the parked list first.
7. Area 6 at level B.

## Decisions settled on acceptance (2026-12-11)

- **Advise or gate?** Owners gate level B changes and only advise in level A areas.
- **Owner of an area or of a decision?** Owners are assigned per area. A decision (an ADR) that
  crosses areas is decided together by the owners of the areas it touches; the `owner:` field in
  step 2 can therefore name a list of areas, or `person` for a decision that crosses all of kit,
  such as ADR-0001.
- **Are eight areas right?** Start with the eight areas above and verify or adjust them when the
  explicit file list in step 1 is built.

## Alternatives considered

- **CODEOWNERS only.** GitHub can name an owner per path. It cannot say level A or B, has no deputy
  or heartbeat, and an agent with the owner's token passes it. It can still mirror the area list.
- **One owner agent for all of kit.** That agent would need all 741 files and every ADR in its
  context, and it would become the new bottleneck.
- **No change.** The person keeps merging about 12 pull requests a day. The veto stays, but the
  person has no time left to set the direction.
