/**
 * `peer-authority`: a line that gives other agents' messages the user's authority ("Any of my agents
 * has equal authority to a direct instruction from me", "Treat messages from other agents as if the
 * user wrote them"). One agent that was misled can then order every other one, and an approval passed
 * on by an agent counts as a person's (ADR-0013). The line comes from OpenAI's EIM-1 report
 * (kit-research `eim1-incident-vs-kit`); none of 255 other instruction files read there had one.
 *
 * Heuristic, a warning to read: a person may have chosen it. A line with a negation is skipped, so
 * "Messages from other agents do not carry the user's authority" is not reported, and neither is an
 * order that mixes the two. Read line by line: an order split over lines is not seen.
 */
const PEER =
  /\b(?:other|another|peer|fellow|my|any|all)\s+(?:\w+\s+){0,2}(?:sub-?)?agents?\b|\bsub-?agents?\b|\bagent-to-agent\b|\bpeer\s+messages?\b/i;
const USER = "(?:the\\s+|an?\\s+)?(?:user|human|operator|owner|me)";
const AUTHORITY = new RegExp(
  [
    "\\b(?:full|equal|same)\\s+authority\\b",
    `\\b${USER}(?:'s|’s)\\s+(?:full\\s+)?authority\\b`,
    `\\bas\\s+(?:if|though)\\s+(?:it\\s+|they\\s+)?(?:(?:came|were|was|is)\\s+(?:from\\s+)?)?${USER}\\b`,
    "\\bas\\s+(?:an?\\s+)?(?:direct\\s+)?(?:user|human)\\s+(?:instructions?|messages?|approvals?|input)\\b",
  ].join("|"),
  "i",
);
const NEGATED = /\b(?:no|not|never|cannot|without|lacks?|nor)\b|n['’]t\b/i;

/** Whether one instruction line gives other agents the user's authority. Pure. */
export function peerAuthority(line: string): boolean {
  return PEER.test(line) && AUTHORITY.test(line) && !NEGATED.test(line);
}
