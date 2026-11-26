# External findings — connect any scanner to `kit check`

kit is the inbound integration point: a third-party security tool doesn't need kit
to know about it. It emits findings in one small, stable shape and `kit check` folds
them into its verdict. This is how a partner scanner, a `kit-plugin-*`, or your own
in-house gate connects to kit **without any change to kit's core**.

## The contract

Append one JSON object per line to **`.kit-scan-results.jsonl`** in the project root
(JSON Lines — one finding per line).

```jsonl
{"source":"snyk","severity":"high","id":"SNYK-JS-LODASH-1","title":"Prototype pollution","package":"lodash"}
{"source":"sentrux","severity":"critical","title":"Public S3 bucket in prod module"}
{"source":"my-inhouse-gate","severity":"medium","title":"Deprecated TLS config"}
```

| Field      | Required | Meaning                                                                                                                                                                                                                   |
| ---------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `source`   | **yes**  | Non-empty tool name. Findings are grouped and reported per source (`external: <source>`).                                                                                                                                 |
| `severity` | **yes**  | `critical` \| `high` \| `medium` \| `low` (case-insensitive). Common aliases fold in: `moderate` → `medium`; `info` / `informational` → `low`. Unrecognized values are surfaced as a parse warning, not silently dropped. |
| `title`    | no       | Short description (used in the detail line).                                                                                                                                                                              |
| `id`       | no       | Stable finding id. kit counts each `(source, id)` pair once, with the worst severity its records carry; records without an `id` each count.                                                                               |
| `package`  | no       | Affected package, if applicable.                                                                                                                                                                                          |
| `evidence` | no       | Source coordinates with `file`, a positive integer `line`, and a rule name in `pattern`.                                                                                                                                    |

Extra keys are ignored, so you can carry your own metadata on the same line.

## How kit treats it

- **`critical` / `high` → FAIL** the security gate (same policy as `npm audit` high/critical).
- **`medium` / `low` → WARN** (surfaced, non-blocking by default).
- Findings are grouped per `source`; the summary reports the counts and the worst severity.
- Repeated records collapse: 1,000 lines over 250 `(source, id)` pairs report 250 findings and
  say how many records repeated an id. Records without an `id` are not collapsed.
- `kit check --json` lists the severity and evidence of each distinct finding in `findingSources`.
  Kit keeps distinct valid positions from repeated records in the order they appeared.
- A finding with no valid position has evidence status `missing` or `invalid`. It keeps its severity.
  Positions come from the report. Kit does not open the named files or use positions as proof of coverage.
- **No file → no-op.** An existing file with no records shows a skip with missing evidence.
- Use a regular UTF-8 file of up to 8 MiB. Kit reports a coverage gap if it cannot read the file.

## Guarantees (no false green)

- Ingestion can only **add or escalate** findings. It can never remove or downgrade a
  finding kit produced, and it **never emits a `pass`** — a garbage or hostile file
  cannot turn the gate green. The only lever a line has is `severity`, and a
  `critical` severity fails regardless of any other keys.
- Kit keeps usable findings from a report with unparseable lines.
  It reports an `external findings (parse)` warning and fails the default scanner-health gate.
- This finding-only format provides no proof that a scanner completed its run or that the findings are recent.
- Deterministic and zero-LLM, like the rest of `kit check`.

## Freshness is the emitter's job

kit ingests exactly what the file says — it does not second-guess it. If your tool
blindly **appends** every run, stale (already-fixed) findings will keep failing the
gate. Emit findings so the file reflects the **current** state: rewrite it per scan.
kit collapses records that repeat a `(source, id)`, so an appended duplicate is counted
once, but a fixed finding still in the file still fails the gate. (The existing `kit-plugin-snyk` / `-wiz` / `-sentrux`
append to this same file — manage rotation accordingly.)

## Minimal example

```bash
# any tool, any language — just write the shape:
echo '{"source":"my-gate","severity":"high","title":"secret in config"}' >> .kit-scan-results.jsonl
kit check --category security   # → "external: my-gate  fail  1 finding(s) (1 high)"
```

That's the whole integration. See also `docs/PLUGIN_DEVELOPMENT.md` for packaging this
as a distributable `kit-plugin-*`.

## AISLE nano-analyzer

AISLE's public nano-analyzer writes `triage.json` and `summary.json` under its
output directory. The `sandstream-kit-plugin-aisle` package consumes those local
files and appends validated findings to `.kit-scan-results.jsonl`:

```ts
import { ingestAisleNanoOutputDir } from "sandstream-kit-plugin-aisle";

await ingestAisleNanoOutputDir("./aisle-results");
```

Only `VALID` triage verdicts are emitted by default. If the nano output lacks
per-finding severity, the adapter falls back to the file-level summary severity,
then `high`, so a validated zero-day candidate fails the kit gate instead of
becoming a silent note.
