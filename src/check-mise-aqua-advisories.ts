import { homedir } from "node:os";

import { localAirGapRefusal } from "./airgap/local-posture.js";
import { observeMiseAquaTrivy } from "./check-mise-aqua-inventory.js";
import {
  osvReleaseCacheKey,
  readOsvReleaseCache,
  writeOsvReleaseCache,
} from "./check-osv-release-cache.js";
import { queryOsvRelease } from "./check-osv-release.js";
import { scannerEvidence, type ScannerGap } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import type { ToolConfig } from "./config.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { reportedFindingLabels } from "./reported-source-evidence.js";

type Runtime = { home: string; env: NodeJS.ProcessEnv; platform: string; arch: string };
type Options = { inheritedAirGap?: boolean; online?: boolean; runtime?: Runtime };
type Release = Parameters<typeof queryOsvRelease>[0];

const TRIVY_TOOL = "aqua:aquasecurity/trivy";
const TRIVY_RELEASE = "0.76.1";
const IDENTITY = { name: "mise Aqua Trivy identity", category: "supply-chain" } as const;
const ADVISORIES = { name: "mise Aqua Trivy advisories", category: "supply-chain" } as const;
type TrivyCheck = typeof IDENTITY | typeof ADVISORIES;

// SHA-256 and size of the root trivy member in each immutable v0.76.1 release archive.
// https://github.com/aquasecurity/trivy/releases/expanded_assets/v0.76.1
const TRIVY_MEMBERS = new Map<string, { size: number; sha256: string }>([
  [
    "darwin-arm64",
    {
      size: 168234370,
      sha256: "5c03401caf9d3cc04d9e0c7f3abd102e97518e8237465cce702162b605535e8d",
    },
  ],
  [
    "darwin-x64",
    {
      size: 180174352,
      sha256: "5ab9d3da7524eb006a11951fb4bf6fc66ab93b773e79bb81a596822958d0daee",
    },
  ],
  [
    "linux-arm64",
    {
      size: 162857120,
      sha256: "b422130ea54e53e142e65c838662e48919ce9c3f23f17d80066b43e70550cb85",
    },
  ],
  [
    "linux-x64",
    {
      size: 176029856,
      sha256: "d1dfca6ae10a1ad4540bb94e64f0510077c47008920a9b554986b39dca573d83",
    },
  ],
]);

function gapRow(base: TrivyCheck, gap: ScannerGap): SecurityCheckResult {
  return scannerEvidence({ ...base, status: "warn", detail: "" }, 0, gap);
}

function deferredRow(
  base: TrivyCheck,
  gap: Pick<ScannerGap, "reason"> & { status: ScannerGap["status"] | "stale" },
): SecurityCheckResult {
  return {
    ...base,
    status: "warn",
    severity: "medium",
    detail: "Coverage unverified: " + gap.reason,
    scanIncomplete: true,
    evidenceStatus: gap.status,
  };
}

function missingIdentity(gap: ScannerGap): SecurityCheckResult[] {
  if (gap.status === "missing" || gap.status === "unsupported")
    return [deferredRow(IDENTITY, gap), deferredRow(ADVISORIES, gap)];
  return [gapRow(IDENTITY, gap), gapRow(ADVISORIES, { ...gap, didNotStart: true })];
}

const changed: ScannerGap = {
  status: "partial",
  reason: "the observed Trivy installation changed during the check",
};

function defaultRuntime(): Runtime {
  return { home: homedir(), env: process.env, platform: process.platform, arch: process.arch };
}

function cachedAdvisories(
  key: string,
  release: Release,
  env: NodeJS.ProcessEnv,
): SecurityCheckResult {
  const hours = Number(env.KIT_OSV_RELEASE_TTL_HOURS);
  const ttlMs =
    Number.isInteger(hours) && hours >= 1 && hours <= 168 ? hours * 3_600_000 : undefined;
  const result = readOsvReleaseCache(key, { ttlMs });
  if ("ids" in result) return advisoryRow(release, result.ids, result.gap);
  return {
    ...deferredRow(ADVISORIES, result.gap),
    suggestion:
      "Run kit check --category security --online to refresh the Trivy release advisories",
  };
}

function advisoryRow(release: Release, ids: string[], gap?: ScannerGap): SecurityCheckResult {
  if (!ids.length)
    return scannerEvidence(
      {
        ...ADVISORIES,
        status: "pass",
        detail: `No known OSV advisory for the Trivy ${release.version} release`,
      },
      0,
      gap,
    );
  const severity = (id: string) => (id.startsWith("MAL-") ? "critical" : "high");
  return scannerEvidence(
    {
      ...ADVISORIES,
      status: "warn",
      severity: ids.some((id) => severity(id) === "critical") ? "critical" : "high",
      detail: `OSV reported ${ids.length} advisory record(s) for the Trivy ${release.version} release`,
      suggestion: "Review the OSV advisory records before using this Trivy release",
      affected: [{ name: release.name, version: release.version }],
      hasFindings: true,
      findingSources: ids.map((id) => ({
        package: release,
        severity: severity(id),
        evidence: reportedFindingLabels(undefined, id),
      })),
    },
    ids.length,
    gap,
  );
}

async function onlineAdvisories(
  identity: SecurityCheckResult,
  release: Release,
  key: string,
  installationUnchanged: () => boolean,
): Promise<SecurityCheckResult[]> {
  const observedAt = Date.now();
  const { ids, gap } = await queryOsvRelease(release);
  if (!installationUnchanged())
    return [gapRow(IDENTITY, changed), advisoryRow(release, ids, changed)];
  const advisory = advisoryRow(release, ids, gap);
  if (
    (!gap || ids.length > 0) &&
    !(await writeOsvReleaseCache(key, ids, { partial: !!gap, now: observedAt }))
  )
    advisory.detail += ". Could not save the advisory result for offline checks";
  if (!installationUnchanged())
    return [gapRow(IDENTITY, changed), advisoryRow(release, ids, changed)];
  return [identity, advisory];
}

/** Compare the configured Trivy installation with the publisher release before querying OSV. */
export async function checkMiseAquaTrivyAdvisories(
  root: string,
  tools: ToolConfig | undefined,
  { inheritedAirGap, online, runtime = defaultRuntime() }: Options = {},
): Promise<SecurityCheckResult[]> {
  const version = tools?.[TRIVY_TOOL];
  if (version === undefined) return [];
  const member = TRIVY_MEMBERS.get(runtime.platform + "-" + runtime.arch);
  if (version !== TRIVY_RELEASE || !member) {
    return missingIdentity({
      status: "unsupported",
      reason: "Kit has no publisher reference for the configured Trivy version and platform",
      didNotStart: true,
    });
  }

  const observed = observeMiseAquaTrivy({ version, ...member }, runtime);
  if (observed.kind === "gap") return missingIdentity(observed.gap);
  if (observed.kind === "mismatch")
    return [
      {
        ...IDENTITY,
        status: "fail",
        detail: `Installed Trivy ${version} does not match the publisher file or required permissions`,
        suggestion: "Review the installed file and restore it from the verified publisher release",
        hasFindings: true,
        severity: "high",
        evidenceStatus: "complete",
        expectedReportedFindingCount: 1,
        findingSources: [
          {
            severity: "high",
            evidence: reportedFindingLabels(undefined, "trivy-publisher-mismatch"),
          },
        ],
      },
      gapRow(ADVISORIES, {
        status: "unavailable",
        reason: "the installed Trivy file did not match the publisher file",
        didNotStart: true,
      }),
    ];

  const identity: SecurityCheckResult = {
    ...IDENTITY,
    status: "pass",
    detail: `Installed Trivy ${version} matches the publisher file by size and SHA-256`,
    evidenceStatus: "complete",
  };
  const refusal = localAirGapRefusal(root, runtime.env, inheritedAirGap);
  if (!observed.unchanged()) return missingIdentity(changed);
  if (refusal) {
    return [identity, deferredRow(ADVISORIES, { status: "unavailable", reason: refusal })];
  }
  const release = {
    name: "github.com/aquasecurity/trivy",
    ecosystem: "Go",
    version: `v${version}`,
  };
  const key = osvReleaseCacheKey(release.ecosystem, release.name, release.version, member.sha256);
  if (!online || isReadOnlyMode()) {
    const cached = cachedAdvisories(key, release, runtime.env);
    if (!observed.unchanged()) return missingIdentity(changed);
    return [identity, cached];
  }
  return onlineAdvisories(identity, release, key, observed.unchanged);
}
