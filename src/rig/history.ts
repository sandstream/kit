/**
 * The adjudications kept for one input, and where a later one changed an earlier outcome.
 *
 * kit owns the record, never the judgement (ADR-0007): this compares what two adjudications
 * decided for the same run and target, and says so. It does not pick which one is right.
 */
import type { RunOutcome } from "./adjudicate.js";
import type { ResultRecord } from "./store.js";

export interface OutcomeChange {
  config: string;
  run: string;
  target: string;
  /** `adjudicatedAt` of the earlier and the later adjudication. */
  from: string;
  to: string;
  before: string;
  /** What the later adjudication decided, or "absent" when it no longer has this run. */
  after: string;
}

/** One line per outcome: what was caught, missed, flagged or failed. */
export function describeOutcome(o: RunOutcome): string {
  const parts = [
    `caught [${[...o.caught].sort().join(",")}]`,
    `missed [${[...o.missed].sort().join(",")}]`,
    `fp ${o.falsePositives}`,
    `unmatched ${o.unmatched}`,
    `dup ${o.duplicates}`,
  ];
  if (o.failed !== undefined) parts.push(`failed (${o.failed})`);
  return parts.join(" ");
}

function keyOf(o: RunOutcome): string {
  return JSON.stringify([o.config, o.run, o.target]);
}

/**
 * Between each pair of consecutive readable adjudications, the run-targets whose outcome
 * changed or disappeared. A run that only appears later (a new findings file) is not a change.
 */
export function outcomeChanges(records: ResultRecord[]): OutcomeChange[] {
  const readable = records.flatMap((r) => (r.result ? [r.result] : []));
  const changes: OutcomeChange[] = [];
  for (let i = 1; i < readable.length; i++) {
    const prev = readable[i - 1];
    const next = new Map(readable[i].outcomes.map((o) => [keyOf(o), describeOutcome(o)]));
    for (const o of prev.outcomes) {
      const before = describeOutcome(o);
      const after = next.get(keyOf(o)) ?? "absent";
      if (after === before) continue;
      changes.push({
        config: o.config,
        run: o.run,
        target: o.target,
        from: prev.adjudicatedAt,
        to: readable[i].adjudicatedAt,
        before,
        after,
      });
    }
  }
  return changes;
}

/** The history section of `kit rig report`: every kept adjudication, then each change. */
export function historyLines(records: ResultRecord[], changes: OutcomeChange[]): string[] {
  if (records.length === 0) {
    return ["", "Adjudications: none kept (result.json predates the kept history)"];
  }
  const lines = ["", `Adjudications (${records.length} kept, oldest first):`];
  for (const r of records) {
    if (!r.result) {
      lines.push(`  ${r.file}  unreadable`);
      continue;
    }
    const signed = r.result.receipt.signature ? "signed" : "unsigned";
    lines.push(`  ${r.result.adjudicatedAt}  ${r.file}  ${signed}`);
  }
  if (changes.length === 0 && records.length > 1) {
    lines.push("  no outcome changed between adjudications");
  }
  for (const ch of changes) {
    lines.push(
      `  changed: config ${ch.config} run ${ch.run} target ${ch.target}`,
      `    ${ch.from}: ${ch.before}`,
      `    ${ch.to}: ${ch.after}`,
    );
  }
  return lines;
}
