import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { scannerRecord } from "../check-scanner-evidence.js";
import { validatedFindingLabel } from "../reported-source-evidence.js";
import { parseJsonObject } from "../utils/json-object.js";

export const DEPLOYMENT_RECEIPT_MAX_BYTES = 64 * 1024;
export const DEPLOYMENT_REPORT_MAX_BYTES = 16 * 1024 * 1024;

type DeploymentEvidenceReason =
  | "no-independent-binding"
  | "unsupported-format"
  | "receipt-missing"
  | "receipt-unreadable"
  | "receipt-digest-mismatch"
  | "invalid-receipt"
  | "unsupported-host"
  | "context-mismatch"
  | "observation-future"
  | "expired-receipt"
  | "report-digest-mismatch"
  | "report-incomplete"
  | "scanner-mismatch";

const sha256Hex = z
  .string()
  .length(64)
  .regex(/^[0-9a-f]+$/);
const identityLabel = z
  .string()
  .min(1)
  .max(256)
  .refine((text) => text === text.trim() && validatedFindingLabel(text) !== undefined);
const canonicalTime = z
  .string()
  .max(27)
  .refine((text) => {
    const date = new Date(text);
    return Number.isFinite(date.getTime()) && date.toISOString() === text;
  });
const scannerSchema = z.strictObject({ name: identityLabel, version: identityLabel });
const supportedHostSchema = z.strictObject({
  platform: z.enum(["linux", "darwin", "win32"]),
  arch: z.enum(["x64", "arm64"]),
});
const contextFields = {
  provider: identityLabel,
  account: identityLabel,
  project: identityLabel,
  artifact: z.string().regex(/^(?:git:[0-9a-f]{40}(?:[0-9a-f]{24})?|oci:sha256:[0-9a-f]{64})$/),
  scanner: scannerSchema,
  scope: z.strictObject({ id: identityLabel, sha256: sha256Hex, count: z.int().positive() }),
  host: z.strictObject({ platform: identityLabel, arch: identityLabel }),
};
const contextSchema = z.strictObject(contextFields);
const receiptSchema = z.strictObject({
  schema: z.literal("kit-deployment-observation/v1"),
  expected: contextSchema,
  observation: z.strictObject({
    ...contextFields,
    observedAt: canonicalTime,
    reportSha256: sha256Hex,
  }),
  expiresAt: canonicalTime,
});

type Scanner = z.infer<typeof scannerSchema>;
type DeploymentContext = Omit<z.infer<typeof contextSchema>, "host"> & {
  host: z.infer<typeof supportedHostSchema>;
};

export type DeploymentEvidence =
  | { status: "unverified"; reason: DeploymentEvidenceReason }
  | {
      status: "bound";
      receiptSha256: string;
      reportSha256: string;
      context: DeploymentContext;
      observedAt: string;
      expiresAt: string;
    };

function unverified(reason: DeploymentEvidenceReason): DeploymentEvidence {
  return { status: "unverified", reason };
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function sameScanner(run: Record<string, unknown>, scanner: Scanner): boolean {
  const driver = scannerRecord(run.tool) ? run.tool.driver : undefined;
  return (
    scannerRecord(driver) && driver.name === scanner.name && driver.version === scanner.version
  );
}

function completedInvocations(run: Record<string, unknown>): boolean {
  const invocations = run.invocations;
  return (
    Array.isArray(invocations) &&
    invocations.length > 0 &&
    invocations.every(
      (invocation) => scannerRecord(invocation) && invocation.executionSuccessful === true,
    )
  );
}

function sarifEvidenceGap(
  report: Uint8Array,
  scanner: Scanner,
): DeploymentEvidenceReason | undefined {
  const parsed = parseJsonObject(report, DEPLOYMENT_REPORT_MAX_BYTES);
  if ("issues" in parsed) return "report-incomplete";
  const { version, runs } = parsed.value;
  if (version !== "2.1.0") return "unsupported-format";
  if ("inlineExternalProperties" in parsed.value) return "report-incomplete";
  if (!Array.isArray(runs) || runs.length === 0) return "report-incomplete";
  for (const run of runs) {
    if (!scannerRecord(run)) return "report-incomplete";
    if ("externalPropertyFileReferences" in run || !Array.isArray(run.results))
      return "report-incomplete";
    if (!sameScanner(run, scanner)) return "scanner-mismatch";
    if (!completedInvocations(run)) return "report-incomplete";
  }
  return undefined;
}

function observationTimeGap(
  observedAt: string,
  expiresAt: string,
  now: number,
): DeploymentEvidenceReason | undefined {
  const observedMs = Date.parse(observedAt);
  const expiresMs = Date.parse(expiresAt);
  if (
    !Number.isFinite(observedMs) ||
    !Number.isFinite(expiresMs) ||
    !Number.isSafeInteger(now) ||
    expiresMs <= observedMs
  ) {
    return "invalid-receipt";
  }
  if (observedMs > now) return "observation-future";
  if (expiresMs <= now) return "expired-receipt";
  return undefined;
}

/** Bind one offline observation to a receipt digest supplied independently of both input files. */
export function verifyDeploymentEvidence(input: {
  report: Uint8Array;
  receipt: Uint8Array;
  receiptSha256: string;
  now: number;
}): DeploymentEvidence {
  const { receipt, receiptSha256, report, now } = input;
  if (receipt.byteLength > DEPLOYMENT_RECEIPT_MAX_BYTES) return unverified("invalid-receipt");
  if (sha256(receipt) !== receiptSha256) return unverified("receipt-digest-mismatch");
  const parsed = parseJsonObject(receipt, DEPLOYMENT_RECEIPT_MAX_BYTES);
  if ("issues" in parsed) return unverified("invalid-receipt");
  const decoded = receiptSchema.safeParse(parsed.value);
  if (!decoded.success) return unverified("invalid-receipt");

  const { expected, observation, expiresAt } = decoded.data;
  const { observedAt, reportSha256, ...observed } = observation;
  const host = supportedHostSchema.safeParse(expected.host);
  if (!host.success || !supportedHostSchema.safeParse(observed.host).success)
    return unverified("unsupported-host");
  if (!isDeepStrictEqual(expected, observed)) return unverified("context-mismatch");

  const timeGap = observationTimeGap(observedAt, expiresAt, now);
  if (timeGap) return unverified(timeGap);
  if (report.byteLength > DEPLOYMENT_REPORT_MAX_BYTES) return unverified("report-incomplete");
  if (sha256(report) !== reportSha256) return unverified("report-digest-mismatch");

  const gap = sarifEvidenceGap(report, expected.scanner);
  if (gap) return unverified(gap);
  return {
    status: "bound",
    receiptSha256,
    reportSha256,
    context: { ...expected, host: host.data },
    observedAt,
    expiresAt,
  };
}
