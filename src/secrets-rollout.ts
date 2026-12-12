import { createHash } from "node:crypto";
import { z } from "zod";
import type { PatchFinding } from "./patch-findings.js";
import type { RolloutKey } from "./secrets-rollout-inventory.js";
import { issuerRevokeHint } from "./secrets-issuer-hint.js";

// These records can come back through memory sync. Keep only the declared fields.
const label = z
  .string()
  .min(1)
  .max(1024)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u);
const keySchema = z.strictObject({
  environment: label,
  name: label,
  source: label,
  sourceBinding: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional(),
  consumers: z.array(label),
});
const findingSchema = z.strictObject({
  name: label,
  version: label,
  ecosystem: label,
  advisory: label,
  risk: z.enum(["malware", "review"]),
});
export const rolloutCase = z.strictObject({
  topic: z.literal("patch-rotation-v1"),
  project: label,
  findings: z.array(findingSchema),
  keys: z.array(keySchema),
});
export type RolloutCase = z.infer<typeof rolloutCase>;

function digest(data: unknown): string {
  return createHash("sha256").update(JSON.stringify(data)).digest("hex");
}

function keyId(key: RolloutKey) {
  return JSON.stringify([key.environment, key.name, key.source]);
}

/** A config edit after the patch must never delete an earlier consumer from the review. */
function combineKeys(snapshot: RolloutKey[], current: RolloutKey[]): RolloutKey[] {
  const keys = new Map<string, RolloutKey>();
  for (const key of [...snapshot, ...current]) {
    const id = keyId(key);
    const consumers = [...(keys.get(id)?.consumers ?? []), ...key.consumers];
    keys.set(id, { ...key, consumers: [...new Set(consumers)].sort() });
  }
  return [...keys.values()].sort((a, b) => keyId(a).localeCompare(keyId(b)));
}

export function makeCase(
  project: string,
  findings: PatchFinding[],
  keys: RolloutKey[],
): RolloutCase {
  return rolloutCase.parse({ topic: "patch-rotation-v1", project, findings, keys });
}

const proof = z.strictObject({
  plan: label,
  execution: z.enum(["unknown", "confirmed", "ruled-out"]),
  exposure: z.enum(["unknown", "possible", "ruled-out"]),
  scopeReviewed: z.boolean(),
  keys: z.array(
    z.strictObject({
      environment: label,
      name: label,
      source: label,
      sourceChanged: z.boolean(),
      oldRejected: z.boolean(),
      issuedTokensChecked: z.boolean(),
      consumers: z.array(z.strictObject({ id: label, newAccepted: z.boolean() })),
    }),
  ),
});
type Proof = z.infer<typeof proof>;

export function planRollout(id: string, nonce: string, record: RolloutCase, current: RolloutKey[]) {
  const keys = combineKeys(record.keys, current);
  const plan = digest([nonce, record, keys, current]);
  const receipt: Proof = {
    plan,
    execution: "unknown",
    exposure: "unknown",
    scopeReviewed: false,
    keys: keys.map(({ environment, name, source, consumers }) => ({
      environment,
      name,
      source,
      sourceChanged: false,
      oldRejected: false,
      issuedTokensChecked: false,
      consumers: consumers.map((consumer) => ({ id: consumer, newAccepted: false })),
    })),
  };
  return {
    id,
    findings: record.findings,
    priority: record.findings.some((f) => f.risk === "malware") ? "urgent" : "review",
    issuerSteps: [...new Set(keys.map((k) => issuerRevokeHint(k.name)).filter(Boolean))],
    receipt,
  };
}
export type RolloutPlan = ReturnType<typeof planRollout>;

/** Compare the whole inventory, including order and duplicates, before using any claims. */
function shape(receipt: Proof) {
  return receipt.keys.map((k) => [k.environment, k.name, k.source, k.consumers.map((c) => c.id)]);
}

function missingChecks(receipt: Proof): string[] {
  const pending: string[] = [];
  if (!receipt.scopeReviewed)
    pending.push("Review execution, exposure and all copies, including unmanaged destinations.");
  if (receipt.exposure === "ruled-out") {
    if (receipt.execution === "unknown")
      pending.push("Execution is unknown. Establish the scope or rotate.");
    return pending;
  }
  if (!receipt.keys.length) pending.push("Inventory missing. Declare all affected keys.");
  for (const key of receipt.keys) {
    pending.push(...keyChecks(key));
  }
  return pending;
}

/** A signature attests to operator observations. No remote credential is tested here. */
export function assessRollout(plan: RolloutPlan, data: unknown) {
  const parsed = proof.safeParse(data);
  if (
    !parsed.success ||
    parsed.data.plan !== plan.receipt.plan ||
    JSON.stringify(shape(parsed.data)) !== JSON.stringify(shape(plan.receipt))
  ) {
    throw new Error(
      "Invalid or stale report. Export the current plan and keep every key and consumer.",
    );
  }
  const receipt = parsed.data;
  const pending = missingChecks(receipt);
  if (
    plan.priority === "urgent" &&
    receipt.exposure === "ruled-out" &&
    receipt.execution !== "ruled-out"
  ) {
    pending.push("Treat executed malware as possible exposure.");
  }
  const decision = receipt.exposure === "ruled-out" ? "no-exposure" : "rotated";
  // Include the digest in the operation. Legacy tokens without an artifact binding must not match.
  const operation = "rollout-" + decision + "-" + digest(receipt).slice(0, 32);
  return { pending, decision, operation };
}

function keyChecks(key: Proof["keys"][number]) {
  const pending: string[] = [];
  const at = [key.environment, key.name, key.source].join(" ");
  if (!key.sourceChanged) pending.push(at + " / confirm replacement at source");
  if (!key.consumers.length) pending.push(at + " / declare consumers");
  for (const consumer of key.consumers) {
    if (!consumer.newAccepted) pending.push(at + " / test new credential on " + consumer.id);
  }
  if (!key.oldRejected) pending.push(at + " / confirm rejection of old credential at issuer");
  if (!key.issuedTokensChecked) pending.push(at + " / check issued tokens and sessions");
  return pending;
}
