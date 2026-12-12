import {
  checkEnvIgnoreProtection,
  confirmsEnvIgnoreProtection,
  type DotenvxFacts,
  type IgnoreCheckResult,
} from "./check-gitignore.js";
import { reportedFindingLabels } from "./reported-source-evidence.js";
import type { SecurityCheckResult } from "./security-types.js";
import { runRequiredInspection } from "./required-security-inspection.js";

type EnvIgnoreInspector = (root: string) => Promise<IgnoreCheckResult | null>;

const check = { category: "secrets", name: ".env gitignored" } as const;
const unverified = { ...check, severity: "medium", didNotRun: true } as const;

/** Verify Git ignore protection and derive the verdict in Kit. */
export async function checkEnvGitignored(
  root: string,
  inspect: EnvIgnoreInspector | null = checkEnvIgnoreProtection,
): Promise<SecurityCheckResult> {
  return runRequiredInspection(inspect && (() => inspect(root)), ignoreVerdict, (failure) => {
    if (failure.kind === "failed") {
      return {
        ...unverified,
        status: "warn",
        detail:
          failure.error instanceof Error
            ? failure.error.message
            : "Git ignore protection could not be verified",
      };
    }
    return { ...unverified, status: "fail", detail: `Git ignore inspection is ${failure.kind}` };
  });
}

function ignoreVerdict(report: IgnoreCheckResult): SecurityCheckResult | null {
  if (!Array.isArray(report.missingPatterns)) return null;
  if (report.missingPatterns.length === 0) {
    if (!confirmsEnvIgnoreProtection(report)) return null;
    return {
      ...check,
      status: "pass",
      detail: "Git ignores dotenv probe paths; no exposed or tracked dotenv secret files",
    };
  }
  const missing = report.missingPatterns
    .map((entry) => `${JSON.stringify(entry.pattern)}: ${entry.reason}`)
    .join("; ");
  const files = [...new Set([...report.trackedFiles, ...report.unignoredFiles])];
  const suggestion =
    "Run kit fix for ignore rules. Review already tracked files separately; ignore rules cannot untrack them.";
  // Only an inspector that listed the dotenv files on disk can say there are none, and a sensitive
  // file Git already sees as tracked or not ignored is never "nothing exposed".
  const envFiles = Array.isArray(report.envFiles) ? report.envFiles : null;
  if (envFiles !== null && envFiles.length === 0 && files.length === 0) {
    const findingSources = dotenvFindingSources(report, "medium");
    return {
      ...check,
      status: "warn",
      detail: `no dotenv secret file in the repository yet, so nothing is exposed today; add the rules before one is created: ${missing}`,
      severity: "medium",
      hasFindings: true,
      expectedReportedFindingCount: findingSources.length,
      findingSources,
      suggestion,
    };
  }
  const present =
    envFiles === null
      ? "the inspector did not report whether a dotenv secret file exists"
      : `a dotenv secret file exists (${Math.max(envFiles.length, files.length)} found)`;
  const findingSources = dotenvFindingSources(report, "high");
  const failed: SecurityCheckResult = {
    ...check,
    status: "fail",
    detail: `${present}, and Git ignore protection is incomplete: ${missing}`,
    files,
    severity: "high",
    hasFindings: true,
    expectedReportedFindingCount: findingSources.length,
    findingSources,
    suggestion,
  };
  return report.dotenvx ? dotenvxVerdict(report, report.dotenvx, failed) : failed;
}

function dotenvFindingSources(
  report: IgnoreCheckResult,
  severity: "high" | "medium",
): NonNullable<SecurityCheckResult["findingSources"]> {
  return [
    ...report.missingRulePatterns.map((pattern) =>
      reportedFindingLabels(undefined, `dotenv-ignore-probe:${pattern}`),
    ),
    ...[...new Set(report.trackedFiles)].map((path) =>
      reportedFindingLabels(path, "dotenv-tracked"),
    ),
    ...[...new Set(report.unignoredFiles)].map((path) =>
      reportedFindingLabels(path, "dotenv-not-ignored"),
    ),
  ].map((evidence) => ({ severity, evidence }));
}

const DOTENVX_SUGGESTION =
  "Keep .env.keys out of Git (it is in the required ignore rules) and give DOTENV_PRIVATE_KEY to CI and production through kit secrets or the platform's secret store, never a committed file.";

/**
 * A committed dotenvx file is the tool's documented workflow (dotenvx README: "Commit your
 * encrypted .env files with your code"), so it warns instead of failing, but only when nothing else
 * is wrong: every value encrypted, no tracked file holds a `DOTENV_PRIVATE_KEY`, the search for one
 * was complete, and every other missing rule or exposed file is one of these dotenvx files.
 * Otherwise the fail stands, saying what the file is.
 */
function dotenvxVerdict(
  report: IgnoreCheckResult,
  facts: DotenvxFacts,
  failed: SecurityCheckResult,
): SecurityCheckResult {
  const clean = new Set(facts.files.filter((f) => f.plaintext === 0).map((f) => f.path));
  const names = facts.files.map((f) => f.path).join(", ");
  const cleanDotEnv = [...clean].some((path) => path.split("/").pop() === ".env");
  const what = `${names} ${facts.files.length > 1 ? "are" : "is"} encrypted with dotenvx (ECIES on secp256k1): committing it exposes the ciphertext to harvest-now-decrypt-later, and the private key must never be committed`;
  const blockers = [
    ...facts.files
      .filter((f) => f.plaintext > 0)
      .map((f) => `${f.path} has ${f.plaintext} value(s) not encrypted`),
    ...facts.privateKeyFiles.map((path) => `${path} holds a DOTENV_PRIVATE_KEY`),
    ...(facts.unread.length
      ? [`${facts.unread.length} tracked file(s) were not searched for a private key`]
      : []),
    // A clean dotenvx file's own entry, and the `.env` rule that would ignore it, are absent on
    // purpose; any other gap stands.
    ...report.missingPatterns
      .filter((entry) => !clean.has(entry.pattern) && !(entry.pattern === ".env" && cleanDotEnv))
      .map((entry) => `${JSON.stringify(entry.pattern)}: ${entry.reason}`),
  ];
  if (blockers.length > 0) {
    return { ...failed, detail: `${what}; still a failure: ${blockers.join("; ")}` };
  }
  const findingSources = dotenvFindingSources(report, "medium");
  return {
    ...check,
    status: "warn",
    severity: "medium",
    detail: `${what}. Every value is encrypted and no tracked file holds a DOTENV_PRIVATE_KEY, so this warns instead of failing`,
    files: [...clean],
    hasFindings: true,
    expectedReportedFindingCount: findingSources.length,
    findingSources,
    suggestion: DOTENVX_SUGGESTION,
  };
}
