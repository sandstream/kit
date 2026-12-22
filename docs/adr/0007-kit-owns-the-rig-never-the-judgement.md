---
id: ADR-0007
title: kit owns the rig, never the judgement — measuring model + kit residual risk
status: accepted
owner: audit
---

# ADR-0007: kit owns the rig, never the judgement

## Decision

kit may measure how well a model performs **together with kit's gates**, and may publish
that measurement. Specifically, kit owns:

- the **frozen input** — a pinned commit plus a pinned prompt/rubric, content-hashed, so
  two runs are answering the same question;
- the **ingest schema** — a model's findings arrive as structured rows (file, line, claim,
  severity) attributed to model, version and date;
- the **deterministic adjudication** — whether a claimed defect is real is decided by the
  repository (test suite, mutation harness, broker denials), never by a model;
- the **arithmetic** — overlap, divergence, caught/missed counts, drift across runs;
- the **receipts** — the same signed, replayable evidence trail every other kit verdict
  carries.

kit does **not** produce a review, rank models by preference, score a judgement's quality,
or call a model at any point. The models run outside kit and hand their output in.

## Rationale — this is about kit's own residual risk, not benchmarking

The earlier framing was that model-vs-model comparison is mush because the judge is
another model. True, but it made this look like a nice-to-have. The real motive is
narrower and more uncomfortable.

**kit's green is a claim about kit's floor, and readers take it as a claim about the
work.** At this ADR's original measurement, `kit check` reported 42 checks, of which
**41 inspected the code and 1 executed it**. That count is historical evidence, not a
stable product invariant: checks have since changed, and the shipped `tierNotice` derives
scope from the checks that actually ran. The underlying observation remains that kit's
floor lives predominantly in the static tier.

Multi-tier verification research ([arXiv:2607.00107](https://arxiv.org/abs/2607.00107) —
8,918 C++ programs across 851 tasks, four tiers, three models plus human-authored code)
found:

> _"AI-generated code is roughly twice as likely as human code to trigger a confirmed
> runtime violation, even after controlling for code length and test pass-rate."_

and, critically, that under **static analysis the two appear equally safe** — a similarity
the authors call misleading. The tiers detect largely different classes of violation; no
single tier suffices.

So on a weak model, `kit check` passing says approximately what it would have said about
human-written code. That is not a false verdict, it is an **uninformative** one presented
in the same colour as an informative one. Without a residual-risk number we cannot say
what our own green is worth — and a governance tool that cannot say that is asserting
trust it has not earned.

## Why this does not break ADR-0001

The zero-LLM contract forbids a model call **in the gate loop**, because that would make
the verdict probabilistic, add egress to the trust boundary, and put a prompt-injection
surface inside the security tool. None of that applies here:

| step                             | actor                  | deterministic?               |
| -------------------------------- | ---------------------- | ---------------------------- |
| produce the work                 | the model, outside kit | no — and it is not a verdict |
| run the gates                    | kit                    | yes                          |
| decide whether a finding is real | the **repository**     | yes                          |
| count, difference, report        | kit                    | yes                          |

No SDK import in `src/**` — which ADR-0001's `forbid_import` rule already enforces, and
which is the mechanical half of this decision. No model judgement decides a pass or fail.
The output is reproducible from the frozen input.

**The precedent is already shipped.** `kit triage` scores a third-party package
deterministically, publishes a claim about code kit does not own, and gates an install on
it — failing closed when it cannot verify rather than passing on thin evidence. This is
`kit triage` pointed at the agent instead of the package.

## Relationship to ADR-0004

ADR-0004 rules that model-shaped work — grilling, specs, review framing — lives above
kit, and that a feature needing a model judgement to decide pass/fail stays out. This ADR
does not weaken that. It draws the line one notch more precisely:

> **Producing or grading a judgement is model-shaped and stays out. Framing the question,
> receiving the answer, and adjudicating it against the repository is substrate, and is
> kit's.**

If those two ever conflict in practice, ADR-0004 wins and the rig is wrong.

## Consequences — three limits that ship with the number, not with its documentation

Any residual-risk figure kit emits must carry these in its own output. Without them the
measurement becomes the false comfort it was built to remove.

1. **Lower bound only.** You can measure only what you can seed. Defects nobody thought to
   inject are invisible. The number is a floor on risk, never a ceiling, and must never be
   phrased as a safety score.
2. **Goodhart.** The moment a defect corpus exists it becomes the thing that gets
   optimised against. It has to rotate, and it must never be published as a benchmark.
3. **Transfer is unproven.** The 2× above is C++ competitive programming. The direction
   transfers — static analysis cannot see what execution can — the constant does not, and
   quoting it as kit's own figure would be borrowed precision.

Also: **`kit check` now states its scope next to its verdict** (`tierNotice`,
`src/cli-checks-shared.ts`), counted from the checks that ran rather than asserted, so the
narrowness above is visible without needing this rig at all. That was the cheap half of
the fix and it shipped first.

## Implementation status

As of 2026-09-21, the scope notice above was shipped and the rig was not.

As of 2026-10-31, the rig is a shipped, experimental command surface: `kit rig plan|ingest|adjudicate|report`
(`src/commands/rig.ts`, `src/rig/`). What shipped matches the decision above:

- **Frozen input**: `rig.toml` names the pinned commit, the reviewer prompt, planted defects with a
  required `tune`/`holdout` split, and clean controls. Its input id is a SHA-256 over the canonical
  manifest plus the prompt and every patch, line endings normalised.
- **Ingest schema**: JSONL rows `{run, config, target, file, line, claim, severity, model,
model_version, date}`, plus a `"none": true` row for a run that found nothing, and an
  optional `model_digest` (see the amendment below). The claim text is
  carried and never interpreted.
- **Deterministic adjudication**: file and line against the planted range within a tolerance; a
  control's findings are false positives. Nothing model-generated decides a verdict.
- **Arithmetic**: recall and control false-positive rate per config, split by `tune` and `holdout`,
  with min/max spread; two configs are compared only by non-overlapping ranges, never below three
  runs each.
- **Receipts**: `result.json` under `.kit/rig/<input-id>/`, a receipt signed through the active
  keystore when an identity exists, and a `rig.adjudicate` audit event.

Every report prints the three limits above. kit still runs no reviewer: the model is invoked
outside kit and hands its findings in. Planting defects from historical fixes and the first
workload (kit's own agent rules) are tracked in `docs/plans/2026-10-29-kit-rig-v1.md`.

## Amendment (2026-11-28): the rig records the instrument's provenance, never judges it

A row's `model` and `model_version` are free text, so two runs labelled `model_version: "latest"`
against different weights were counted as one instrument. An ingest row may now carry an optional
**`model_digest`**: the caller's statement of which weights produced the run, as
`<scheme>:<value>` (a content hash such as `sha256:<64 hex>`, or a provider snapshot id such as
`snapshot:<id>`). The owner approved this on 2026-11-28.

What kit does with it, and only this:

- **Validates its shape.** No whitespace, a bounded length, and for `sha256`, `sha384` and
  `sha512` the exact hex length. One run of one target declared with two digests is malformed.
- **Records it.** It stays in the stored findings file, which the receipt names by hash, so the
  signature binds it. `result.json` lists the instruments per config (model, version, digest, run
  count).
- **Shows it.** `kit rig report` prints the instruments and warns when one config's model and
  version label covers two digests, or digested and undigested runs.

What kit does not do with it:

- **It is never required.** A row without it is accepted exactly as before.
- **kit never computes or verifies it.** kit runs no model and reads no weights. The digest is an
  attestation by the caller, not proof, and every report that shows one prints a fourth line:
  _"model_digest is self-declared: kit did not run the model and cannot prove the findings came
  from those weights."_
- **It never adjudicates.** No digest changes whether a finding caught a defect, any recall or
  false-positive number, or a comparison verdict. A test holds that a run's numbers are the same
  with and without a digest.

This keeps the line above: recording provenance is receipts (the rig's), deciding what the
provenance means is judgement (outside kit). Source: kit-research note
`calculus-of-association-vs-kit.md`.

## Status of enforcement

This ADR carries **no `kit-enforce` block**, and that is deliberate rather than an
oversight: its mechanical half is already ADR-0001's `forbid_import` over `src/**`, and
duplicating it here would give two rules that can drift apart. What this ADR adds is a
boundary that a human applies in review — which is why it is listed as _documented, not
enforced_, and why building the rig before this file existed would have been the erosion
it guards against.

The 2026-11-28 amendment is narrower and is held by tests, not by review alone:
`src/rig/model-digest.test.ts` (optional, shape-checked, one digest per run of a target, shown with
the self-declared line), `src/rig/instruments.test.ts` (one instrument per declared digest, and the
warning when one label covers two) and `src/commands/rig.test.ts` (carried into `result.json` and
the report, and a run's numbers are identical with and without a digest). They are not listed in
`enforced_by:`, because that field would make `kit adr list` present the whole ADR as enforced,
and its core boundary is still applied in review.
