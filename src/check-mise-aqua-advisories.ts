import { homedir } from "node:os";

import { localAirGapRefusal } from "./airgap/local-posture.js";
import { observeMiseAquaInstallation } from "./check-mise-aqua-inventory.js";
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
type AquaCheck = { name: string; category: "supply-chain" };
type AquaRelease = {
  configKey: string;
  title: string;
  version: string;
  advisoryRelease: Release;
  layout: Parameters<typeof observeMiseAquaInstallation>[2];
  files: Readonly<Partial<Record<string, { size: number; sha256: string }>>>;
};
type ToolChecks = {
  title: string;
  identity: AquaCheck;
  advisories: AquaCheck;
  changed: ScannerGap;
};

const AQUA_RELEASES: readonly AquaRelease[] = [
  {
    configKey: "aqua:aquasecurity/trivy",
    title: "Trivy",
    version: "0.76.1",
    advisoryRelease: { name: "github.com/aquasecurity/trivy", ecosystem: "Go", version: "v0.76.1" },
    layout: { directory: "aqua-aquasecurity-trivy", executable: "trivy" },
    // Root trivy member of each authenticated immutable release archive.
    // https://github.com/aquasecurity/trivy/releases/expanded_assets/v0.76.1
    files: {
      "darwin-arm64": {
        size: 168234370,
        sha256: "5c03401caf9d3cc04d9e0c7f3abd102e97518e8237465cce702162b605535e8d",
      },
      "darwin-x64": {
        size: 180174352,
        sha256: "5ab9d3da7524eb006a11951fb4bf6fc66ab93b773e79bb81a596822958d0daee",
      },
      "linux-arm64": {
        size: 162857120,
        sha256: "b422130ea54e53e142e65c838662e48919ce9c3f23f17d80066b43e70550cb85",
      },
      "linux-x64": {
        size: 176029856,
        sha256: "d1dfca6ae10a1ad4540bb94e64f0510077c47008920a9b554986b39dca573d83",
      },
    },
  },
  {
    configKey: "aqua:trufflesecurity/trufflehog",
    title: "TruffleHog",
    version: "3.99.7",
    advisoryRelease: {
      name: "github.com/trufflesecurity/trufflehog/v3",
      ecosystem: "Go",
      version: "v3.99.7",
    },
    layout: { directory: "aqua-trufflesecurity-trufflehog", executable: "trufflehog" },
    // Root trufflehog members. Archive digests verified against the signed checksum manifest.
    // https://github.com/trufflesecurity/trufflehog/releases/tag/v3.99.7
    files: {
      "darwin-arm64": {
        size: 174818578,
        sha256: "703641fe619be1b92d71dd5e1461cdaa7e68f485ac33b0aa48e0920d09f0242f",
      },
      "darwin-x64": {
        size: 185101568,
        sha256: "1e026d67141986822232a68ecb5879f276cf588967d3da137a59fe8fa8779d89",
      },
      "linux-arm64": {
        size: 31473496,
        sha256: "c51ee8bd6082eaccfd9cb5ff10d3fe1fc883332a0bb312868aeaff4d988c4493",
      },
      "linux-x64": {
        size: 37218836,
        sha256: "6d0bac530e0cd46a6c0afca6eb2102b34706aa84faec14b987f2941314ceb02a",
      },
    },
  },
  {
    configKey: "aqua:hadolint/hadolint",
    title: "Hadolint",
    version: "2.15.1",
    advisoryRelease: { name: "hadolint", ecosystem: "Hackage", version: "2.15.1" },
    layout: { directory: "aqua-hadolint-hadolint", executable: "hadolint" },
    // The signed build attests these raw release files. The installation observer checks POSIX permissions.
    // https://github.com/hadolint/hadolint/releases/tag/v2.15.1
    files: {
      "darwin-arm64": {
        size: 102616248,
        sha256: "5c09f3213f8e40406abe048233d985eebef336d4a6a20021be47fadb6cf480a2",
      },
      "darwin-x64": {
        size: 23407592,
        sha256: "ffe9bb18b23d5ed1eae50237aecdbb523d016e96da0bd4e7aa432040acfc3fde",
      },
      "linux-arm64": {
        size: 60491096,
        sha256: "f6198ef8090f404dbb771abfee086eb8c48ac177f30da7fd3510aca35b344b5d",
      },
      "linux-x64": {
        size: 55661096,
        sha256: "c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507",
      },
    },
  },
];

function toolChecks(title: string): ToolChecks {
  return {
    title,
    identity: { name: `mise Aqua ${title} identity`, category: "supply-chain" },
    advisories: { name: `mise Aqua ${title} advisories`, category: "supply-chain" },
    changed: {
      status: "partial",
      reason: `the observed ${title} installation changed during the check`,
    },
  };
}

function gapRow(base: AquaCheck, gap: ScannerGap): SecurityCheckResult {
  return scannerEvidence({ ...base, status: "warn", detail: "" }, 0, gap);
}

function deferredRow(
  base: AquaCheck,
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

function missingIdentity(checks: ToolChecks, gap: ScannerGap): SecurityCheckResult[] {
  if (gap.status === "missing" || gap.status === "unsupported")
    return [deferredRow(checks.identity, gap), deferredRow(checks.advisories, gap)];
  return [gapRow(checks.identity, gap), gapRow(checks.advisories, { ...gap, didNotStart: true })];
}

function defaultRuntime(): Runtime {
  return { home: homedir(), env: process.env, platform: process.platform, arch: process.arch };
}

function cachedAdvisories(
  checks: ToolChecks,
  key: string,
  release: Release,
  env: NodeJS.ProcessEnv,
): SecurityCheckResult {
  const hours = Number(env.KIT_OSV_RELEASE_TTL_HOURS);
  const ttlMs =
    Number.isInteger(hours) && hours >= 1 && hours <= 168 ? hours * 3_600_000 : undefined;
  const result = readOsvReleaseCache(key, { ttlMs });
  if ("ids" in result) return advisoryRow(checks, release, result.ids, result.gap);
  return {
    ...deferredRow(checks.advisories, result.gap),
    suggestion: `Run kit check --category security --online to refresh the ${checks.title} release advisories`,
  };
}

function advisoryRow(
  checks: ToolChecks,
  release: Release,
  ids: string[],
  gap?: ScannerGap,
): SecurityCheckResult {
  if (!ids.length)
    return scannerEvidence(
      {
        ...checks.advisories,
        status: "pass",
        detail: `No known OSV advisory for the ${checks.title} ${release.version} release`,
      },
      0,
      gap,
    );
  const severity = (id: string) => (id.startsWith("MAL-") ? "critical" : "high");
  return scannerEvidence(
    {
      ...checks.advisories,
      status: "warn",
      severity: ids.some((id) => severity(id) === "critical") ? "critical" : "high",
      detail: `OSV reported ${ids.length} advisory record(s) for the ${checks.title} ${release.version} release`,
      suggestion: `Review the OSV advisory records before using this ${checks.title} release`,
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
  checks: ToolChecks,
  identity: SecurityCheckResult,
  release: Release,
  key: string,
  installationUnchanged: () => boolean,
): Promise<SecurityCheckResult[]> {
  const { changed } = checks;
  const observedAt = Date.now();
  const { ids, gap } = await queryOsvRelease(release);
  if (!installationUnchanged())
    return [gapRow(checks.identity, changed), advisoryRow(checks, release, ids, changed)];
  const advisory = advisoryRow(checks, release, ids, gap);
  if (
    (!gap || ids.length > 0) &&
    !(await writeOsvReleaseCache(key, ids, { partial: !!gap, now: observedAt }))
  )
    advisory.detail += ". Could not save the advisory result for offline checks";
  if (!installationUnchanged())
    return [gapRow(checks.identity, changed), advisoryRow(checks, release, ids, changed)];
  return [identity, advisory];
}

function mismatchedIdentity(
  checks: ToolChecks,
  version: string,
  executable: string,
): SecurityCheckResult[] {
  return [
    {
      ...checks.identity,
      status: "fail",
      detail: `Installed ${checks.title} ${version} does not match the publisher file or required permissions`,
      suggestion: "Review the installed file and restore it from the verified publisher release",
      hasFindings: true,
      severity: "high",
      evidenceStatus: "complete",
      expectedReportedFindingCount: 1,
      findingSources: [
        {
          severity: "high",
          evidence: reportedFindingLabels(undefined, `${executable}-publisher-mismatch`),
        },
      ],
    },
    gapRow(checks.advisories, {
      status: "unavailable",
      reason: `the installed ${checks.title} file did not match the publisher file`,
      didNotStart: true,
    }),
  ];
}

async function checkAquaTool(
  root: string,
  tool: AquaRelease,
  version: string,
  { inheritedAirGap, online, runtime }: Options & { runtime: Runtime },
): Promise<SecurityCheckResult[]> {
  const checks = toolChecks(tool.title);
  const member = tool.files[runtime.platform + "-" + runtime.arch];
  if (version !== tool.version || !member) {
    return missingIdentity(checks, {
      status: "unsupported",
      reason: `Kit has no publisher reference for the configured ${tool.title} version and platform`,
      didNotStart: true,
    });
  }

  const observed = observeMiseAquaInstallation({ version, ...member }, runtime, tool.layout);
  if (observed.kind === "gap") return missingIdentity(checks, observed.gap);
  if (observed.kind === "mismatch")
    return mismatchedIdentity(checks, version, tool.layout.executable);

  const identity: SecurityCheckResult = {
    ...checks.identity,
    status: "pass",
    detail: `Installed ${tool.title} ${version} matches the publisher file by size and SHA-256`,
    evidenceStatus: "complete",
  };
  const refusal = localAirGapRefusal(root, runtime.env, inheritedAirGap);
  if (!observed.unchanged()) return missingIdentity(checks, checks.changed);
  if (refusal) {
    return [identity, deferredRow(checks.advisories, { status: "unavailable", reason: refusal })];
  }
  const release = tool.advisoryRelease;
  const key = osvReleaseCacheKey(release.ecosystem, release.name, release.version, member.sha256);
  if (!online || isReadOnlyMode()) {
    const cached = cachedAdvisories(checks, key, release, runtime.env);
    if (!observed.unchanged()) return missingIdentity(checks, checks.changed);
    return [identity, cached];
  }
  return onlineAdvisories(checks, identity, release, key, observed.unchanged);
}

/** Compare configured Aqua installations with their publisher releases before querying OSV. */
export async function checkMiseAquaAdvisories(
  root: string,
  tools: ToolConfig | undefined,
  { inheritedAirGap, online, runtime = defaultRuntime() }: Options = {},
): Promise<SecurityCheckResult[]> {
  const rows: SecurityCheckResult[] = [];
  for (const tool of AQUA_RELEASES) {
    const version = tools?.[tool.configKey];
    if (version === undefined) continue;
    rows.push(...(await checkAquaTool(root, tool, version, { inheritedAirGap, online, runtime })));
  }
  return rows;
}
