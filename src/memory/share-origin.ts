/**
 * Who stands behind a shared entry. An agent that runs `kit memory share` uses the person's git
 * name, so without this its own one-off choice was stored, and later recalled, as that person's
 * decision: never aging, and ranked above everything kit derived (kit-research
 * `multi-agent-governance-vs-kit`).
 */
import { detectAgentSession } from "../agent-session.js";
import type { SharedEntry, SharedProvenance } from "./shared.js";

/** The origin of an entry shared without `--provenance`: a person's only outside an agent session. */
export function defaultProvenance(env: NodeJS.ProcessEnv): SharedProvenance {
  return detectAgentSession(env) ? "derived" : "operator";
}

/** The author as recall shows it; an entry no person stated says so next to the name. */
export function authorLabel(
  entry: Pick<SharedEntry, "author" | "provenance" | "unreviewed">,
): string {
  return `${entry.author}${originMark(entry)}`;
}

/** The same mark for the briefs that show no author: empty for a reviewed entry a person stated. */
export function originMark(entry: Pick<SharedEntry, "provenance" | "unreviewed">): string {
  const marks = [
    ...((entry.provenance ?? "operator") === "operator" ? [] : ["not stated by a person"]),
    ...(entry.unreviewed ? ["not reviewed"] : []),
  ];
  return marks.length ? ` (${marks.join("; ")})` : "";
}

/** What `kit memory share` tells an agent whose entry was stored as derived by default. */
export const DERIVED_NOTE =
  "recorded as derived, not as a person's decision; if a person decided it, share it with --provenance operator";
