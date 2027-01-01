/**
 * What `gate-bash` does with each kind of refusal when it comes from a script FILE.
 *
 * A command an agent types is refused when kit cannot read it: the agent can write it literally. A
 * script file cannot be written that way (`cp "$src" "$out"`), and refusing every line kit cannot
 * resolve stopped 37 % of ordinary scripts. The owner decided on 2026-12-22: in a script file kit
 * refuses the dangerous actions it can name, and only warns about what it cannot read.
 *
 * Two things decide, never the wording of a message:
 *   - `SCRIPT_RULE`: `refuse` for a class that names an action, `warn` for one that says kit does
 *     not know what runs or installs. Typed over every class, so a new one does not compile without
 *     a choice.
 *   - `Refusal.unread`: set where the refusal is made when a class that names an action was reached
 *     by not knowing (`git status` did not answer, the branch or host is a variable). It warns.
 *
 * The gate's checks each stop at their first finding. So `warnsOnly` is asked where a finding is
 * made: it notes one that only warns and tells the check to go on, and a force push after an
 * unreadable `cp` is still found. Outside `readingScriptFile` it always says no: typed commands are
 * refused as before.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import type { Refusal, RefusalClass } from "./install-gate-next-step.js";

export const SCRIPT_RULE: Record<RefusalClass, "refuse" | "warn"> = {
  // Pushes, publishes, deploys, merges, approvals.
  "force push": "refuse",
  "push to the default branch": "refuse",
  "reaches a host other than origin's": "refuse",
  "package publish": "refuse",
  "production deploy": "refuse",
  "deploy (preview)": "refuse",
  "app store submission": "refuse",
  "infrastructure change with approval skipped": "refuse",
  "merges into the base branch": "refuse",
  "approves a pull request": "refuse",
  // Deletions.
  "discards uncommitted work": "refuse",
  "deletes untracked files": "refuse",
  "deletes stashed work": "refuse",
  "deletes an unmerged branch": "refuse",
  "recursive delete of what cannot be rebuilt": "refuse",
  "cloud resource deletion": "refuse",
  "data deletion": "refuse",
  "overwrites a disk": "refuse",
  "stash shared by worktrees": "refuse",
  "unread skill files": "refuse",
  // Secrets, credentials, money and access.
  "reads or replaces the GitHub token": "refuse",
  "reads a forge token": "refuse",
  "prints a vault secret": "refuse",
  "reads a credential store": "refuse",
  "reads wallet key material": "refuse",
  "moves value": "refuse",
  "creates a long-lived cloud key": "refuse",
  "changes who can access the cloud account": "refuse",
  "changes a secret": "refuse",
  "changes a configuration variable": "refuse",
  "runs or switches a workflow": "refuse",
  "changes who can access or change the repository": "refuse",
  "deletes or hands over a repository or release": "refuse",
  "cloud metadata service": "refuse",
  "env file sent as data": "refuse",
  "credential store sent as data": "refuse",
  "env file written through the shell": "refuse",
  // The machine, the gates and other agents.
  "installs a remote-access agent": "refuse",
  "container with full access to the machine": "refuse",
  "changes trusted root certificates": "refuse",
  "weakens a security control": "refuse",
  "switches to production": "refuse",
  "signs kit's own scope": "refuse",
  "installs persistence": "refuse",
  "git hook bypass": "refuse",
  "install-script grant": "refuse",
  "nested agent with approvals off": "refuse",
  "nested agent through an MCP tool": "refuse",
  "answers a permission prompt": "refuse",
  "unreadable MCP server": "refuse",
  "remote MCP server": "refuse",
  "changes kit's trail": "refuse",
  "changes the gate's own wiring": "refuse",
  "changes who must approve": "refuse",
  "gate-fire proof": "refuse",
  // A package triage said no to, or a skills folder filled; what kit could not triage is `unread`.
  "untriaged code": "refuse",
  // `[policy].untriaged_scripts = "deny"`: the project's own setting.
  "untriaged install scripts": "refuse",
  // Only ever about a typed command.
  "script the command writes first": "refuse",
  "unreadable tool call": "refuse",
  // kit does not know what these run or install.
  "push whose target branch cannot be read": "warn",
  "piped payload": "warn",
  "wrapper option": "warn",
  "source configuration": "warn",
  "foreign source": "warn",
  "unsupported repository source": "warn",
  "command substitution": "warn",
  "computed command in inline code": "warn",
  "unreadable nested command": "warn",
};

const reading = new AsyncLocalStorage<Refusal[]>();

/** Run `work` as the reading of a script file; `unread` is what it warns of, in order. */
export async function readingScriptFile<T>(
  work: () => Promise<T>,
): Promise<{ result: T; unread: Refusal[] }> {
  const unread: Refusal[] = [];
  return { result: await reading.run(unread, work), unread };
}

/** The same for a reader beside the gate, which warns of the same text itself. */
export const asScriptFile = <T>(work: () => T): T => reading.run([], work);

/** Is a script file being read? */
export const inScriptFile = (): boolean => reading.getStore() !== undefined;

/** Note `found` and say yes when, in the script file being read, it is only to be warned of. */
export function warnsOnly(found: Refusal): boolean {
  const unread = reading.getStore();
  if (!unread || (SCRIPT_RULE[found.refusal] === "refuse" && !found.unread)) return false;
  if (!unread.some((u) => u.reason === found.reason)) unread.push(found);
  return true;
}
