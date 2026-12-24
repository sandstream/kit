/**
 * Declared flags that accept no value, from contracts/command-flags.json. Generated with
 * src/flag-surface.ts by derive-command-flags.mjs --emit; flag-surface-generation.test.ts
 * checks it. Missing commands have no value contract.
 */

export const COMMAND_BARE_FLAGS: Record<string, readonly string[]> = {
  "agent-audit": ["--accept-rules", "--accept-user-surfaces", "--json"],
  "create-plugin": ["--skip-install"],
  governance: [],
  guard: [],
  "guard-observe": [],
  ingest: ["--json"],
  open: [],
  "pr-worker": ["--dry-run", "--json"],
  run: ["--inject"],
  whoami: ["--json"],
};

/** Return known flags without values, or null when this command has no declaration. */
export function flagsWithoutValuesForCommand(verb: string): readonly string[] | null {
  return Object.hasOwn(COMMAND_BARE_FLAGS, verb) ? COMMAND_BARE_FLAGS[verb] : null;
}
