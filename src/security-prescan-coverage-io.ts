import { createHash } from "node:crypto";
import { constants, type BigIntStats } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import { z } from "zod";
import { PRESCAN_BUILTIN_CHECK_IDS } from "./security-prescan-check-ids.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { writeFileExclusive } from "./utils/exclusive-file.js";
import { parseJsonObject } from "./utils/json-object.js";
import { sameIdentity } from "./utils/same-file.js";

const COVERAGE_VERSION = "kit-prescan-coverage/v1";
const MULTI_SCANNER_COVERAGE_VERSION = "kit-prescan-coverage/v2";
const BUMBLEBEE_COVERAGE_VERSION = "kit-prescan-coverage/v3";
const BUILTIN_CHECK_COVERAGE_VERSION = "kit-prescan-coverage/v4";
const MAX_COVERAGE_BYTES = 1024 * 1024;
const MAX_REPORT_BYTES = 64 * 1024 * 1024;
const REPORT_SIZE_LIMIT = "Prescan report exceeds the 64 MiB read limit";
const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);
const canonicalTimeSchema = z.string().max(27).refine(isCanonicalTime);
const repoSchema = z
  .string()
  .min(1)
  .max(4096)
  .refine((repo) => repo.trim() !== "" && !/[\x00-\x1f\x7f]/.test(repo));
const witnessSchema = z.strictObject({
  repo: repoSchema,
  scope: sha256Schema,
  history: sha256Schema,
});
const npmWitnessSchema = z.strictObject({
  repo: repoSchema,
  lockfile: z.enum(["npm-shrinkwrap.json", "package-lock.json"]),
});
const bumblebeeWitnessSchema = z.strictObject({
  repo: repoSchema,
  catalog: sha256Schema,
});

const builtinCheckWitnessSchema = z.strictObject({
  repo: repoSchema,
  check: z.enum(PRESCAN_BUILTIN_CHECK_IDS),
  scope: sha256Schema,
});

export type PrescanCoverageWitness = z.infer<typeof witnessSchema>;
export type NpmPrescanCoverageWitness = z.infer<typeof npmWitnessSchema>;
export type BumblebeePrescanCoverageWitness = z.infer<typeof bumblebeeWitnessSchema>;
export type PrescanCheckWitness = z.infer<typeof builtinCheckWitnessSchema>;

const coverageFields = {
  reportSha256: sha256Schema,
  generationSha256: sha256Schema,
  startedAt: canonicalTimeSchema,
  observedAt: canonicalTimeSchema,
};
const legacyCoverageSchema = z.strictObject({
  ...coverageFields,
  version: z.literal(COVERAGE_VERSION),
  scanner: z.literal("gitleaks"),
  witnesses: z.array(witnessSchema).min(1).refine(uniqueRepos),
});
const npmCoverageSchema = z.array(npmWitnessSchema).min(1).refine(uniqueRepos);
const bumblebeeWitnessesSchema = z.array(bumblebeeWitnessSchema).min(1).refine(uniqueRepos);
const multiScannerCoverageSchema = z.strictObject({
  ...coverageFields,
  version: z.literal(MULTI_SCANNER_COVERAGE_VERSION),
  witnesses: z.array(witnessSchema).refine(uniqueRepos),
  npmAudit: npmCoverageSchema,
});
const bumblebeeCoverageSchema = z.strictObject({
  ...coverageFields,
  version: z.literal(BUMBLEBEE_COVERAGE_VERSION),
  witnesses: z.array(witnessSchema).refine(uniqueRepos),
  npmAudit: npmCoverageSchema.optional(),
  bumblebee: bumblebeeWitnessesSchema,
});
const builtinCheckCoverageSchema = z.strictObject({
  ...coverageFields,
  version: z.literal(BUILTIN_CHECK_COVERAGE_VERSION),
  witnesses: z.array(witnessSchema).refine(uniqueRepos),
  npmAudit: npmCoverageSchema.optional(),
  bumblebee: bumblebeeWitnessesSchema.optional(),
  builtinChecks: z.array(builtinCheckWitnessSchema).min(1).refine(uniqueChecks),
});
const coverageSchema = z
  .discriminatedUnion("version", [
    legacyCoverageSchema,
    multiScannerCoverageSchema,
    bumblebeeCoverageSchema,
    builtinCheckCoverageSchema,
  ])
  .refine(({ startedAt, observedAt }) => Date.parse(startedAt) <= Date.parse(observedAt));

type CoverageStatus = "missing" | "unavailable" | "malformed" | "mismatched" | "stale";

type ReportPair =
  | {
      bytes: Buffer;
      coverageStatus: "verified";
      coverage: PrescanCoverageWitness[];
      npmAudit?: NpmPrescanCoverageWitness[];
      bumblebee?: BumblebeePrescanCoverageWitness[];
      builtinChecks?: PrescanCheckWitness[];
      startedAt: string;
      observedAt: string;
    }
  | { bytes: Buffer; coverageStatus: CoverageStatus; coverage?: never };

type ReportSnapshot = { bytes: Buffer; stat?: BigIntStats };

function uniqueRepos(witnesses: ReadonlyArray<{ repo: string }>): boolean {
  return new Set(witnesses.map(({ repo }) => repo)).size === witnesses.length;
}

function uniqueChecks(witnesses: readonly PrescanCheckWitness[]): boolean {
  return (
    new Set(witnesses.map(({ repo, check }) => JSON.stringify([repo, check]))).size ===
    witnesses.length
  );
}

function isCanonicalTime(raw: string): boolean {
  const date = new Date(raw);
  return Number.isFinite(date.getTime()) && date.toISOString() === raw;
}

function sha256(bytes: string | Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function generationSha256(stat: BigIntStats): string {
  return sha256(
    [stat.dev, stat.ino, stat.size, stat.birthtimeNs, stat.mtimeNs, stat.ctimeNs].join(":"),
  );
}

function sameGeneration(expected: BigIntStats, observed: BigIntStats | undefined): boolean {
  return (
    !!observed?.isFile() &&
    sameIdentity(expected, observed) &&
    expected.size === observed.size &&
    expected.birthtimeNs === observed.birthtimeNs &&
    expected.mtimeNs === observed.mtimeNs &&
    expected.ctimeNs === observed.ctimeNs
  );
}

async function pathStillNamesReport(path: string, snapshot: BigIntStats): Promise<boolean> {
  const entry = await lstat(path, { bigint: true }).catch(() => undefined);
  return sameGeneration(snapshot, entry);
}

async function readReportBytes(file: FileHandle, initialSize: bigint): Promise<Buffer> {
  if (initialSize > BigInt(MAX_REPORT_BYTES)) throw new Error(REPORT_SIZE_LIMIT);
  const chunks: Buffer[] = [];
  let total = 0;
  while (total <= MAX_REPORT_BYTES) {
    const buffer = Buffer.allocUnsafe(Math.min(64 * 1024, MAX_REPORT_BYTES + 1 - total));
    const { bytesRead } = await file.read(buffer, 0, buffer.length, total);
    if (bytesRead === 0) return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, total);
    chunks.push(buffer.subarray(0, bytesRead));
    total += bytesRead;
  }
  throw new Error(REPORT_SIZE_LIMIT);
}

async function readSnapshot(path: string): Promise<ReportSnapshot> {
  const file = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0), 0o600);
  try {
    const before = await file.stat({ bigint: true });
    if (!before.isFile()) throw new Error("Prescan report is not a regular file");
    const bytes = await readReportBytes(file, before.size);
    const after = await file.stat({ bigint: true }).catch(() => undefined);
    const stable =
      before.size === BigInt(bytes.length) &&
      sameGeneration(before, after) &&
      (await pathStillNamesReport(path, before));
    return { bytes, stat: stable ? before : undefined };
  } finally {
    await file.close();
  }
}

/** Read the legacy bytes even if the optional coverage cannot be verified. */
export async function readPrescanReportPair(reportPath: string): Promise<ReportPair> {
  const { bytes, stat } = await readSnapshot(reportPath);
  let sidecar: Buffer | null;
  try {
    sidecar = readRegularFileBytesIfPresent(`${reportPath}.coverage.json`, MAX_COVERAGE_BYTES);
  } catch {
    return { bytes, coverageStatus: "unavailable" };
  }
  if (sidecar === null) return { bytes, coverageStatus: "missing" };
  const decoded = parseJsonObject(sidecar, MAX_COVERAGE_BYTES);
  if (!("value" in decoded)) return { bytes, coverageStatus: "malformed" };
  const coverage = coverageSchema.safeParse(decoded.value);
  if (!coverage.success) return { bytes, coverageStatus: "malformed" };
  const data = coverage.data;
  if (data.reportSha256 !== sha256(bytes)) return { bytes, coverageStatus: "mismatched" };
  if (
    !stat ||
    data.generationSha256 !== generationSha256(stat) ||
    !(await pathStillNamesReport(reportPath, stat))
  )
    return { bytes, coverageStatus: "stale" };
  return {
    bytes,
    coverageStatus: "verified",
    coverage: data.witnesses,
    ...("npmAudit" in data && data.npmAudit && { npmAudit: data.npmAudit }),
    ...("bumblebee" in data && { bumblebee: data.bumblebee }),
    ...("builtinChecks" in data && { builtinChecks: data.builtinChecks }),
    startedAt: data.startedAt,
    observedAt: data.observedAt,
  };
}

function coverageVersionFields(
  npmAudit: readonly NpmPrescanCoverageWitness[],
  bumblebee: readonly BumblebeePrescanCoverageWitness[],
  builtinChecks: readonly PrescanCheckWitness[],
) {
  if (builtinChecks.length > 0)
    return {
      version: BUILTIN_CHECK_COVERAGE_VERSION,
      builtinChecks,
      ...(npmAudit.length > 0 && { npmAudit }),
      ...(bumblebee.length > 0 && { bumblebee }),
    };
  if (bumblebee.length > 0)
    return {
      version: BUMBLEBEE_COVERAGE_VERSION,
      bumblebee,
      ...(npmAudit.length > 0 && { npmAudit }),
    };
  if (npmAudit.length > 0) return { version: MULTI_SCANNER_COVERAGE_VERSION, npmAudit };
  return { version: COVERAGE_VERSION, scanner: "gitleaks" };
}

type CoverageOptions = {
  startedAt?: string;
  npmAudit?: readonly NpmPrescanCoverageWitness[];
  bumblebee?: readonly BumblebeePrescanCoverageWitness[];
  builtinChecks?: readonly PrescanCheckWitness[];
};

/** Publish findings first. Each file is exclusive, so a collision cannot overwrite a report. */
export async function writePrescanReportPair(
  reportPath: string,
  jsonl: string,
  coverage: readonly PrescanCoverageWitness[],
  observedAt: string,
  {
    startedAt = observedAt,
    npmAudit = [],
    bumblebee = [],
    builtinChecks = [],
  }: CoverageOptions = {},
): Promise<string | undefined> {
  await writeFileExclusive(reportPath, jsonl, 0o600);
  if (coverage.length + npmAudit.length + bumblebee.length + builtinChecks.length === 0)
    return undefined;
  try {
    const { bytes, stat } = await readSnapshot(reportPath);
    if (!stat || !bytes.equals(Buffer.from(jsonl))) return undefined;
    const payload = coverageSchema.safeParse({
      ...coverageVersionFields(npmAudit, bumblebee, builtinChecks),
      reportSha256: sha256(bytes),
      generationSha256: generationSha256(stat),
      startedAt,
      observedAt,
      witnesses: coverage,
    });
    if (!payload.success) return undefined;
    const text = `${JSON.stringify(payload.data)}\n`;
    if (Buffer.byteLength(text) > MAX_COVERAGE_BYTES) return undefined;
    const sidecarPath = `${reportPath}.coverage.json`;
    await writeFileExclusive(sidecarPath, text, 0o600);
    return sidecarPath;
  } catch {
    return undefined;
  }
}
