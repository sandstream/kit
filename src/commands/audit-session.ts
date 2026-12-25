// `kit audit session [<id>] [--json]`: what kit's gates recorded for one session and its agents.
import { existsSync, readFileSync } from "node:fs";
import type { AuditEvent } from "../audit.js";
import { sessionAccount, type AgentAccount } from "../audit-session.js";
import { sanitizeDisplayText } from "../display-text.js";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";

const LIMIT_NOTE =
  "This is what kit's gates saw in this checkout, not all that was done. Of the calls that passed, only a git push and a host inside a signed scope are recorded, and that the gate let them through, not that they succeeded. A session with no row may have run where kit's gates are not wired.";
const MAX_REASON = 200;

/** Every row that parses, and how many lines did not. */
function readRows(path: string): { events: AuditEvent[]; unreadable: number } {
  const events: AuditEvent[] = [];
  let unreadable = 0;
  if (!existsSync(path)) return { events, unreadable };
  for (const line of readFileSync(path, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      events.push(JSON.parse(line) as AuditEvent);
    } catch {
      unreadable++;
    }
  }
  return { events, unreadable };
}

const shown = (value: string): string => sanitizeDisplayText(value).slice(0, MAX_REASON);

function printAgent(a: AgentAccount): void {
  const asked = a.asked ? `, ${a.asked} asked a person` : "";
  console.log(`\n  ${c.bold}${shown(a.agent)}${c.reset}: ${a.refused.length} refused${asked}`);
  for (const r of a.refused)
    console.log(`    ${c.red}✗${c.reset} ${r.at.slice(0, 19)} ${r.gate}: ${shown(r.reason)}`);
  for (const push of a.pushes) console.log(`    → git push ${shown(push)}`);
  if (a.hosts.length) console.log(`    → hosts: ${a.hosts.map(shown).join(", ")}`);
}

export function cmdAuditSession(args: readonly string[], logPath: string): boolean {
  const { events, unreadable } = readRows(logPath);
  const account = sessionAccount(
    events,
    args.find((a) => !a.startsWith("-")),
  );
  if (hasFlag([...args], "--json")) {
    console.log(JSON.stringify({ ...account, unreadable, note: LIMIT_NOTE }, null, 2));
    return true;
  }
  console.log(`${c.bold}kit audit session${c.reset} ${shown(account.session ?? "")}`);
  if (account.agents.length === 0) {
    console.log(`  no record: kit's gates wrote no row for this session in ${logPath}`);
  } else {
    console.log(`  ${account.from!.slice(0, 19)} to ${account.to!.slice(0, 19)} UTC`);
    account.agents.forEach(printAgent);
  }
  console.log();
  if (account.refusedWithoutSession)
    console.log(`  ${account.refusedWithoutSession} refusal(s) in the log name no session`);
  if (unreadable)
    console.log(`  ${c.yellow}!${c.reset} ${unreadable} line(s) of the log could not be read`);
  console.log(`  ${c.dim}${LIMIT_NOTE}${c.reset}`);
  return true;
}
