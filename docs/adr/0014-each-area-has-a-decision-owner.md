---
id: ADR-0014
title: Each area of kit has a decision owner, and a person owns what cannot be delegated
status: proposed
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
- Keys and audit stay two areas. The signing keys of the audit log belong to both, so a change to
  them needs both owners.

The exact file list is a separate pull request (see "Order of work").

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

### 4. Start small

- Level B starts in one area only. Area 6 (memory) is the first candidate: it has no level A
  paths, and the modules plan (phase 2) will give it clear interfaces.
- Areas 1 and 3 get an owner agent that advises and watches, but they stay level A for merges.
- The other areas get an owner field and a file list only, with no agent, until there is a need.

## What this changes today

Nothing. This ADR is proposed and gates nothing. While it is proposed, the person merges every
pull request as before.

## What must exist before level B starts

1. This ADR is accepted.
2. The area file list exists, and a test fails when a source file has no area or two areas.
3. The merge rule that requires a review receipt (`P3`) is built. It is deferred today. Without it
   an owner's decision is advice, not a gate.
4. The summary of level B merges that the person reads each week exists.
5. One area has run level B for at least two weeks, and the person has read its summaries.

## Order of work

Each step is one pull request:

1. The area file list, with its test (no file without an area, no file in two areas).
2. An `owner:` field in ADR frontmatter. `adr check` refuses an accepted ADR without an owner.
3. A read-only `kit_consult` tool in kit's MCP server: area, files, ADRs, open items. No model.
4. Heartbeat receipts for owners, and the warning in `kit check`.
5. The first owner agent, for area 6, at level B.

## Open questions for the person

- **Advise or gate?** With advice, anyone may decide but must ask the owner first. That removes the
  bottleneck but needs trust. With a gate, the owner can stop a change. This draft lets owners gate
  level B and only advise in level A areas.
- **Owner of an area or of a decision?** This draft gives owners to areas. A decision (an ADR) can
  cross areas. Then the owners of all the areas it touches decide together.
- **Are eight areas right?** The file sort was by name, not by content. Some files can be in the
  wrong area. The file list in step 1 will show this.

## Alternatives considered

- **CODEOWNERS only.** GitHub can name an owner per path. It cannot say level A or B, has no deputy
  or heartbeat, and an agent with the owner's token passes it. It can still mirror the area list.
- **One owner agent for all of kit.** That agent would need all 741 files and every ADR in its
  context, and it would become the new bottleneck.
- **No change.** The person keeps merging about 12 pull requests a day. The veto stays, but the
  person has no time left to set the direction.
