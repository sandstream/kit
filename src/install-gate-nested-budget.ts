/**
 * How much nested command text one `gate-bash` decision reads, and what happens past it.
 *
 * Every reader takes the text a shell runs inside a command (`$(…)`, `sh -c '…'`, `cmd /c …`) and
 * reads it as a command. Those readers used to stop at a length or a count and then report
 * "nothing found", so the gate passed a command it had not read. They now read all of it. What
 * bounds the work is this budget: a command that repeats carriers until the nested text is far
 * larger than the command itself throws `UnreadableNesting`, and the gate refuses it. A long
 * command is not refused for its length: each character normally counts a few times.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import type { Refusal } from "./install-gate-next-step.js";

/** The nested text one reader may take from one text. */
const PER_TEXT = 2_000_000;
/** The nested text all readers together may take for one decision. */
const PER_DECISION = 20_000_000;

/** Nested command text that kit did not read to the end. It must refuse, never pass. */
export class UnreadableNesting extends Error {
  constructor() {
    super("the command nests more command text than kit reads");
    this.name = "UnreadableNesting";
  }
}

const decision = new AsyncLocalStorage<{ left: number }>();

/** Counts the nested text taken from one text; throws past the limit. */
export class NestedBudget {
  private left = PER_TEXT;

  spend(characters: number): void {
    this.left -= characters;
    const shared = decision.getStore();
    if (shared) shared.left -= characters;
    if (this.left < 0 || (shared && shared.left < 0)) throw new UnreadableNesting();
  }
}

/** Whether `err` says nested text went unread, outside a decision that would refuse for it. */
export function isUnreadOutsideDecision(err: unknown): boolean {
  return err instanceof UnreadableNesting && decision.getStore() === undefined;
}

export const UNREADABLE_NESTING: Refusal = {
  reason:
    "UNREADABLE COMMAND: it nests commands inside commands (`$(…)`, `sh -c '…'`, `cmd /c …`) " +
    "deeper or more often than kit reads, so kit cannot tell what would run (fail-closed)",
  refusal: "unreadable nested command",
};

/** Run one decision under a shared budget; `refuse` gives the verdict when it runs out. */
export async function withinNestedBudget<T>(
  decide: () => Promise<T>,
  refuse: (refusal: Refusal) => T,
): Promise<T> {
  try {
    return await decision.run({ left: PER_DECISION }, decide);
  } catch (err) {
    if (err instanceof UnreadableNesting) return refuse(UNREADABLE_NESTING);
    throw err;
  }
}
