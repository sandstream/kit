/**
 * Public internal boundary for kit's coverage-mapping module (ADR-0003,
 * modules plan phase 5).
 *
 * Non-coverage code must depend on this module instead of importing
 * `src/coverage/registry.ts`, `src/coverage/standard.ts`, or
 * `src/coverage/coverage.ts` directly. The check and review paths do not
 * import this module at all.
 *
 * Callers always receive an explicit `status`:
 *   - `"ready"`   — pinned standards and report builders are available.
 *   - `"missing"` — mappings could not be loaded; `reason` explains why.
 *
 * A missing coverage module is never turned into a passing or empty-clean
 * result. Reports emitted here are deterministic evidence maps, never
 * compliance attestations or certifications.
 */
import { createRequire } from "node:module";
import type { SecurityCheckResult } from "../security-types.js";
import type { Bucket } from "./coverage.js";
import type { CoverageStandard } from "./registry.js";

export type { Bucket };

export type CoverageColorBucket = (bucket: Bucket, label: string) => string;

export interface CoverageStandardInfo {
  readonly key: string;
  readonly label: string;
  readonly version: string;
  readonly kind: "asvs" | "descriptor";
}

export interface CoverageSummary {
  readonly total: number;
  readonly auto: number;
  readonly gap: number;
  readonly manual: number;
  readonly na: number;
  readonly autoVerified?: number;
  readonly autoFailing?: number;
  readonly autoUnrun?: number;
}

export interface CoverageEvaluation {
  readonly key: string;
  readonly label: string;
  readonly version: string;
  readonly text: string;
  readonly json: unknown;
  readonly summary: CoverageSummary;
}

export interface CoverageModule {
  readonly status: "ready";
  readonly standards: readonly CoverageStandardInfo[];
  readonly standardKeys: readonly string[];
  getStandard(key: string): CoverageStandardInfo | undefined;
  enabledStandards(configStandards?: readonly string[]): CoverageStandardInfo[];
  isStandardEnabled(key: string, configStandards?: readonly string[]): boolean;
  evaluate(
    key: string,
    results?: readonly SecurityCheckResult[],
    colorBucket?: CoverageColorBucket,
  ): CoverageEvaluation | undefined;
  evaluateAll(
    configStandards?: readonly string[],
    results?: readonly SecurityCheckResult[],
    colorBucket?: CoverageColorBucket,
  ): CoverageEvaluation[];
}

export interface MissingCoverageModule {
  readonly status: "missing";
  readonly reason: string;
}

export type CoverageModuleResult = CoverageModule | MissingCoverageModule;

export interface CoverageBackend {
  readonly standards: readonly CoverageStandard[];
  readonly buildCoverageReport: typeof import("./coverage.js").buildCoverageReport;
  readonly formatCoverageText: typeof import("./coverage.js").formatCoverageText;
  readonly buildStandardReport: typeof import("./standard.js").buildStandardReport;
  readonly formatStandardText: typeof import("./standard.js").formatStandardText;
  readonly enabledCoverageStandards: typeof import("./registry.js").enabledCoverageStandards;
  readonly isCoverageStandardEnabled: typeof import("./registry.js").isCoverageStandardEnabled;
}

export type CoverageModuleLoader = () => CoverageBackend;

const defaultColorBucket: CoverageColorBucket = (_bucket, label) => label;

function toInfo(std: CoverageStandard): CoverageStandardInfo {
  return {
    key: std.key,
    label: std.label,
    version: std.version,
    kind: std.kind,
  };
}

function defaultLoader(): CoverageBackend {
  const req = createRequire(import.meta.url);
  const registry = req("./registry.js") as typeof import("./registry.js");
  const coverage = req("./coverage.js") as typeof import("./coverage.js");
  const standard = req("./standard.js") as typeof import("./standard.js");
  return {
    standards: registry.COVERAGE_STANDARDS,
    buildCoverageReport: coverage.buildCoverageReport,
    formatCoverageText: coverage.formatCoverageText,
    buildStandardReport: standard.buildStandardReport,
    formatStandardText: standard.formatStandardText,
    enabledCoverageStandards: registry.enabledCoverageStandards,
    isCoverageStandardEnabled: registry.isCoverageStandardEnabled,
  };
}

function evaluateStandard(
  backend: CoverageBackend,
  std: CoverageStandard,
  results?: readonly SecurityCheckResult[],
  colorBucket: CoverageColorBucket = defaultColorBucket,
): CoverageEvaluation {
  const mutableResults = results ? [...results] : undefined;
  if (std.kind === "asvs") {
    const report = backend.buildCoverageReport(mutableResults);
    return {
      key: std.key,
      label: std.label,
      version: std.version,
      text: backend.formatCoverageText(report, colorBucket),
      json: report,
      summary: report.summary,
    };
  }
  const report = backend.buildStandardReport(std.descriptor!, mutableResults);
  return {
    key: std.key,
    label: std.label,
    version: std.version,
    text: backend.formatStandardText(report, colorBucket),
    json: report,
    summary: report.summary,
  };
}

/**
 * Open the coverage-mapping module.
 *
 * Uses lazy synchronous loading so importing this module does not pull the
 * framework descriptor tables into commands that never ask for coverage.
 */
export function openCoverageModule(options?: {
  loader?: CoverageModuleLoader;
}): CoverageModuleResult {
  let backend: CoverageBackend;
  try {
    backend = (options?.loader ?? defaultLoader)();
  } catch (err) {
    return {
      status: "missing",
      reason: err instanceof Error ? err.message : String(err),
    };
  }

  const standards = backend.standards.map(toInfo);
  const standardKeys = standards.map((s) => s.key);
  const byKey = new Map(backend.standards.map((s) => [s.key, s]));

  return {
    status: "ready",
    standards,
    standardKeys,
    getStandard(key: string): CoverageStandardInfo | undefined {
      const std = byKey.get(key);
      return std ? toInfo(std) : undefined;
    },
    enabledStandards(configStandards?: readonly string[]): CoverageStandardInfo[] {
      return backend.enabledCoverageStandards(configStandards).map(toInfo);
    },
    isStandardEnabled(key: string, configStandards?: readonly string[]): boolean {
      return backend.isCoverageStandardEnabled(key, configStandards);
    },
    evaluate(
      key: string,
      results?: readonly SecurityCheckResult[],
      colorBucket?: CoverageColorBucket,
    ): CoverageEvaluation | undefined {
      const std = byKey.get(key);
      if (!std) return undefined;
      return evaluateStandard(backend, std, results, colorBucket);
    },
    evaluateAll(
      configStandards?: readonly string[],
      results?: readonly SecurityCheckResult[],
      colorBucket?: CoverageColorBucket,
    ): CoverageEvaluation[] {
      return backend
        .enabledCoverageStandards(configStandards)
        .map((std) => evaluateStandard(backend, std, results, colorBucket));
    },
  };
}
