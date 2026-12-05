import {
  checkEnvIgnoreProtection,
  confirmsEnvIgnoreProtection,
  type IgnoreCheckResult,
} from "./check-gitignore.js";
import type { SecurityCheckResult } from "./check-security.js";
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
    return {
      ...check,
      status: "warn",
      detail: `no dotenv secret file in the repository yet, so nothing is exposed today; add the rules before one is created: ${missing}`,
      severity: "medium",
      suggestion,
    };
  }
  const present =
    envFiles === null
      ? "the inspector did not report whether a dotenv secret file exists"
      : `a dotenv secret file exists (${Math.max(envFiles.length, files.length)} found)`;
  return {
    ...check,
    status: "fail",
    detail: `${present}, and Git ignore protection is incomplete: ${missing}`,
    files,
    severity: "high",
    suggestion,
  };
}
