/**
 * Aider commits with `git commit --no-verify` unless `git-commit-verify` is on, so kit's git
 * hooks (pre-commit secret scan, commit gates) never run on Aider's commits.
 *
 * Evidence (Aider-AI/aider at 5dc9490bb35f9729ef2c95d00a19ccd30c26339c):
 *   - `--git-commit-verify` defaults to False (`aider/args.py:491-496`).
 *   - `aider/repo.py:278-279` appends `--no-verify` when it is false.
 *   - Config files: `.aider.conf.yml` in the cwd, the git root and the home directory, in that
 *     priority (`aider/main.py:464-477`), and `AIDER_*` environment variables
 *     (`auto_env_var_prefix="AIDER_"`, `aider/args.py:41`), which configargparse ranks above files.
 *
 * Read-only. A line-level read of the one key, not a YAML parser: `git-commit-verify: true`
 * (YAML 1.1 booleans, as PyYAML reads them).
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import {
  reportedFindingLabels,
  reportedSourcePosition,
  type SourceEvidence,
} from "./reported-source-evidence.js";

/** Files that mark a repository Aider works in (same markers `installAiderRules` uses). */
const AIDER_MARKERS = [".aider.conf.yml", ".aider.chat.history.md", ".aider.input.history"];
const NAME = "aider git hooks";

function yamlScalar(raw: string): string {
  return raw.replace(/\s+#.*$/, "").trim();
}

/** PyYAML's YAML 1.1 booleans. Pure. */
function yamlBool(raw: string): boolean | undefined {
  const v = yamlScalar(raw)
    .replace(/^["']|["']$/g, "")
    .toLowerCase();
  if (["true", "yes", "on", "y"].includes(v)) return true;
  if (["false", "no", "off", "n"].includes(v)) return false;
  return undefined;
}

/** The `git-commit-verify` value a `.aider.conf.yml` sets, or undefined. Pure. */
export function aiderCommitVerify(confYml: string): boolean | undefined {
  const entry = aiderCommitVerifyEntry(confYml);
  return entry && yamlBool(entry.raw);
}

function aiderCommitVerifyEntry(confYml: string) {
  let entry: { raw: string; line: number } | undefined;
  for (const [index, line] of confYml.split(/\r?\n/).entries()) {
    const m = /^git-commit-verify\s*:\s*(.*)$/.exec(line);
    if (m) entry = { raw: m[1], line: index + 1 };
  }
  return entry;
}

function checkedYamlBool(raw: string): boolean | undefined {
  const scalar = yamlScalar(raw);
  // The legacy helper also tolerates unpaired quotes. The check needs an intact scalar.
  return /^(?:[a-z]+|"[a-z]+"|'[a-z]+')$/i.test(scalar) ? yamlBool(scalar) : undefined;
}

type AiderSetting =
  | { value: boolean; source: string; evidence: SourceEvidence }
  | { source: string; gap: "partial" | "unavailable" };

function readConf(path: string, source: string): AiderSetting | undefined {
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    return { source, gap: "unavailable" };
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { source, gap: "partial" };
  }
  const setting = aiderCommitVerifyEntry(text);
  if (setting === undefined) return undefined;
  const value = checkedYamlBool(setting.raw);
  return value === undefined
    ? { source, gap: "partial" }
    : {
        value,
        source,
        evidence: reportedSourcePosition(source, setting.line, "aider-git-commit-verify-disabled"),
      };
}

/** The effective setting: env first, then repo `.aider.conf.yml`, then the home one. */
function effectiveAiderCommitVerify(
  root: string,
  home: string,
  env: Record<string, unknown>,
): AiderSetting {
  const fromEnv = env.AIDER_GIT_COMMIT_VERIFY;
  if (typeof fromEnv === "string") {
    const value = yamlBool(fromEnv);
    if (value !== undefined)
      return {
        value,
        source: "AIDER_GIT_COMMIT_VERIFY",
        evidence: reportedFindingLabels(undefined, "aider-git-commit-verify-env-disabled"),
      };
  }
  for (const [file, shown] of [
    [join(root, ".aider.conf.yml"), ".aider.conf.yml"],
    [join(home, ".aider.conf.yml"), "~/.aider.conf.yml"],
  ] as const) {
    const setting = readConf(file, shown);
    if (setting !== undefined) return setting;
  }
  return {
    value: false,
    source: "Aider's default",
    evidence: reportedFindingLabels(undefined, "aider-git-commit-verify-default-disabled"),
  };
}

function coverageGap(source: string, gap: "partial" | "unavailable"): SecurityCheckResult {
  const reason = gap === "unavailable" ? "could not be read" : "could not be parsed";
  return {
    category: "exposure",
    name: NAME,
    status: "warn",
    severity: "medium",
    didNotRun: true,
    scanIncomplete: true,
    evidenceStatus: gap,
    detail: `Aider's git-commit-verify setting is unverified because ${source} ${reason}`,
  };
}

/** `kit check` row: warn when Aider works in this repository and commits with --no-verify. */
export function checkAiderCommitVerify(
  root: string,
  home: string,
  env: Record<string, unknown> = process.env,
): SecurityCheckResult[] {
  if (!AIDER_MARKERS.some((f) => existsSync(join(root, f)))) return [];
  const setting = effectiveAiderCommitVerify(root, home, env);
  if ("gap" in setting) return [coverageGap(setting.source, setting.gap)];
  const { value, source, evidence } = setting;
  if (value) {
    return [
      {
        category: "exposure",
        name: NAME,
        status: "pass",
        detail: `Aider runs git hooks on its commits (git-commit-verify: true, from ${source})`,
      },
    ];
  }
  return [
    {
      category: "exposure",
      name: NAME,
      status: "warn",
      severity: "medium",
      hasFindings: true,
      expectedLocatedFindingCount: evidence.status === "located" ? 1 : 0,
      expectedReportedFindingCount: evidence.status === "missing" ? 1 : 0,
      findingSources: [{ severity: "medium", evidence }],
      detail: `Aider commits with --no-verify (${source}), so kit's git hooks do not run on Aider's commits`,
      suggestion:
        "add `git-commit-verify: true` to .aider.conf.yml, so Aider's commits go through the pre-commit hooks",
    },
  ];
}
