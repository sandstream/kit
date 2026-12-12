import { flagValue, hasFlag } from "./utils/flags.js";
import { checkSignedApproval } from "./approval-tokens.js";
import { readRegularFileIfPresent } from "./upstream-safe-read.js";
import { assessRollout, type RolloutPlan } from "./secrets-rollout.js";
import { finishRollout, openRollouts, startRollout } from "./secrets-rollout-ledger.js";
import { appendAuditEventDirect } from "./audit.js";

const usage =
  "Usage: kit secrets rollout [start | plan ID | verify ID --path FILE | close ID --path FILE] [--json]";
const instructions = [
  "Check execution and access logs. A package finding alone cannot establish execution.",
  "Contain active compromise first. Get operator approval before replacing credentials on a clean system.",
  "Use kit secrets incident per backend and environment. Rotate at the issuer and update the store.",
  "Refresh each server from the vault. Redeploy cloud services and update CI secrets. Check unmanaged copies.",
  "Test each live consumer. Check rejection of old credentials and revoke outstanding sessions.",
  "Use kit secrets rollout plan ID --json to export the report. Record checks without credential values.",
];

function printPlan(plan: RolloutPlan) {
  console.log("Open", plan.id, plan.priority);
  for (const f of plan.findings)
    console.log(" ", f.ecosystem, f.name, f.version, f.advisory, f.risk);
  if (!plan.receipt.keys.length) console.log("  No declared keys. Identify affected credentials.");
  for (const k of plan.receipt.keys) {
    console.log(
      " ",
      k.environment,
      k.name,
      k.source,
      "=>",
      k.consumers.map((c) => c.id).join(", ") || "unknown destinations",
    );
  }
  for (const step of plan.issuerSteps) console.log(step);
}

async function verify(plan: RolloutPlan, path: string, close: boolean, json: boolean) {
  const report: unknown = JSON.parse(readRegularFileIfPresent(path) ?? "null");
  const { pending, decision, operation } = assessRollout(plan, report);
  const environment = "rollout";
  const approved =
    !pending.length && checkSignedApproval({ operation, environment }, process.cwd()).approved;
  const approve =
    pending.length || approved ? null : "kit policy approve " + operation + " --env rollout";
  const closed = close && approved && (await finishRollout(plan.id, plan.receipt.plan));
  if (closed) {
    await appendAuditEventDirect({
      operation: "secrets.rollout.close",
      environment,
      success: true,
      metadata: { id: plan.id, decision, operation },
    });
  }
  showResult({ id: plan.id, pending, decision, approved, approve, closed }, json);
  return close ? closed : approved;
}

/** Never resolve a key or choose a destination for a write from repository-controlled metadata. */
export async function cmdSecretsRollout(args = process.argv.slice(4)): Promise<boolean> {
  const json = hasFlag(args, "--json");
  const action = args[0]?.startsWith("--") ? "list" : (args[0] ?? "list");
  const id = args[1];
  try {
    if (action === "start") return await start(json);
    const all = await openRollouts();
    if (action === "list") {
      list(all, json);
      return true;
    }
    const selected = all.find((p) => p.id === id);
    if (!selected) throw new Error("Unknown review.");
    if (action === "plan") {
      if (json) console.log(JSON.stringify(selected.receipt, null, 2));
      else printPlan(selected);
      return true;
    }
    const path = flagValue(args, "--path");
    if ((action === "verify" || action === "close") && path)
      return await verify(selected, path, action === "close", json);
  } catch {
    console.error(
      "Cannot read or update the review. Check the ID, local ledger, current inventory and report format.",
    );
  }
  console.error(usage);
  return false;
}

function showResult(
  result: {
    id: string;
    pending: string[];
    decision: string;
    approved: boolean;
    approve: string | null;
    closed: boolean;
  },
  json: boolean,
) {
  const { pending, approved, approve, closed } = result;
  if (json) console.log(JSON.stringify(result));
  else {
    if (pending.length === 0) console.log("Operator report:", result.decision);
    for (const step of pending) console.log("Pending:", step);
    if (approve)
      console.log("Operator confirmation required. Review this report, then run", approve);
    if (approved)
      console.log(
        closed
          ? "Closed on signed operator evidence."
          : "Signed operator report. No live provider checks by kit.",
      );
  }
}

function list(all: RolloutPlan[], json: boolean) {
  if (json) console.log(JSON.stringify(all, null, 2));
  else if (!all.length)
    console.log(
      "No open rotation reviews on this device. Use kit secrets rollout start to open one.",
    );
  else {
    all.forEach(printPlan);
    for (const step of instructions) console.log(step);
  }
}

async function start(json: boolean) {
  const created = await startRollout();
  if (!created) return false;
  console.log(
    json
      ? JSON.stringify({ id: created })
      : "Opened rotation review " + created + ". Run kit secrets rollout.",
  );
  return true;
}
