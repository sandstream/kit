/**
 * The one line kit prints next to every "rotate" or "revoke" step for a leaked credential.
 *
 * Some token-stealing worms watch the token they stole and wipe the home folder once it starts
 * returning 401/403: the strutil-core gem worm and AI Hulud both carry that handler (kit-research
 * `strutil-core-gem-worm-vs-kit`, `ai-hulud-agent-config-worm-vs-kit`). Revoking from the machine
 * that runs the worm is the trigger. So the order is: contain the host, then revoke from a clean
 * device. One fixed sentence, so every surface says the same thing and a test can find it.
 */
import { c } from "./utils/colors.js";

export const CONTAIN_BEFORE_REVOKE =
  "Contain first: if this machine may run a token-stealing worm, disconnect it and stop its agent sessions (image it if you need evidence), then revoke from a clean device; some worms wipe the home folder when their stolen token stops working.";

/** A rotation playbook's revoke step (`kit secrets rotate --from-cli`), after the line above. */
export function printRevokeStep(revokeStep: string): void {
  console.log(`${c.yellow}!${c.reset} ${CONTAIN_BEFORE_REVOKE}`);
  console.log(`${c.bold}Revoke the old key (after smoke-test):${c.reset}`);
  for (const line of revokeStep.split("\n")) console.log(`  ${c.yellow}$${c.reset} ${line}`);
}
