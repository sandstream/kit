/**
 * The `deny rule liveness` row of `kit check`: are kit's Claude Code deny rules still where
 * `kit agent-config` wrote them?
 *
 * `kit agent-config` writes twelve deny rules (`KIT_DENY_RULES`: credential directories, `.env*`
 * with the `.env.example` carve-out, force push, `git reset --hard`) into the project
 * `.claude/settings.json`; `--user` writes no deny rule. kit-research
 * `prismor-always-allowed-rules-vs-kit` deleted five of them and added three allows to
 * `.claude/settings.local.json`, and no `kit check` row changed. `enforcement gate liveness`
 * checks the hooks only.
 *
 * - **Applies** where `kit agent-config` wrote the deny rules: its marker
 *   `.claude/.kit-deny-rules-installed` is present, or `.claude/settings.json` holds any kit deny
 *   rule. Otherwise it skips: a fresh clone or CI, and a checkout whose gates came from `kit setup`
 *   or `kit hooks gates`, which write no deny rule.
 * - **Fails** when a kit deny rule is missing from `.claude/settings.json` (all of them count:
 *   fail closed, the set is fixed), or when that file no longer parses. The detail names each
 *   missing rule and the repair: `kit agent-config` appends the missing ones and keeps the rest.
 * - **Overriding allows:** Claude Code applies deny rules before allow rules, so an allow in
 *   `.claude/settings.local.json` that matches a kit deny rule takes effect only once that deny
 *   rule is gone. Such an allow is named in the failure when its deny rule is missing, and named in
 *   the passing detail otherwise, so the next removal is not a surprise.
 *
 * Read-only and deterministic. It reads two files and never runs anything they name.
 */
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { KIT_DENY_RULES, denyRulesMarkerPath } from "./agent-config-strict.js";
import { scannerObject, scannerRecord } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { locateJsonPathLines } from "./json-property-lines.js";
import {
  allowsOverridingKitDeny,
  heldKitDenyRules,
  missingKitDenyRules,
  permissionListsOf,
  type DenyOverride,
} from "./kit-deny-rules.js";
import {
  reportedFindingLabels,
  reportedPositionOrLabels,
  type FindingSource,
} from "./reported-source-evidence.js";

const NAME = "deny rule liveness";
const SETTINGS = ".claude/settings.json";
const LOCAL = ".claude/settings.local.json";
const REPAIR = "Run: kit agent-config (it appends the missing deny rules and keeps the rest)";
const LOCAL_OVERRIDE = "kit-deny-rule-local-override";

function readSettings(path: string): { text?: string; unavailable?: true } {
  try {
    return { text: readFileSync(path, "utf-8") };
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? {} : { unavailable: true };
  }
}

function markAllowValues(text: string, matching: ReadonlySet<string>): string {
  const keySeparator = /[ \t\r\n]*:/y;
  // The JSON has already parsed. Only replace matching values, leaving keys, indexes and lines
  // intact. The existing JSON locator can then locate the object standing in for each string.
  return text.replace(/"(?:[^"\\]|\\.)*"/g, (token, offset: number) => {
    keySeparator.lastIndex = offset + token.length;
    return !keySeparator.test(text) && matching.has(JSON.parse(token) as string) ? "{}" : token;
  });
}

function overrideSources(text: string | undefined, live: DenyOverride[]): FindingSource[] {
  if (text === undefined || live.length === 0) return [];
  const permissions = scannerObject(text)?.permissions;
  if (!scannerRecord(permissions) || !Array.isArray(permissions.allow)) return [];
  const matching = new Set(live.map(({ allow }) => allow));
  const allows: unknown[] = permissions.allow;
  const paths = allows.flatMap((value, index) =>
    typeof value === "string" && matching.has(value) ? [["permissions", "allow", index]] : [],
  );
  const lines = locateJsonPathLines(markAllowValues(text, matching), paths);
  return paths.map((_, index) => ({
    severity: "high",
    evidence: reportedPositionOrLabels(LOCAL, lines?.[index], LOCAL_OVERRIDE),
  }));
}

function describeOverrides(overrides: DenyOverride[]): string {
  const allows = [...new Set(overrides.map((o) => o.allow))];
  return allows.join(", ");
}

const fail = (detail: string): SecurityCheckResult => ({
  category: "exposure",
  name: NAME,
  status: "fail",
  severity: "high",
  detail,
  suggestion: REPAIR,
});

function coverageFailure(
  detail: string,
  evidenceStatus: "malformed" | "unavailable",
): SecurityCheckResult {
  return { ...fail(detail), didNotRun: true, scanIncomplete: true, evidenceStatus };
}

function missingRuleFailure(
  missing: string[],
  live: DenyOverride[],
  local: string | undefined,
): SecurityCheckResult {
  const allowed = live.length > 0 ? `; ${LOCAL} allows ${describeOverrides(live)}` : "";
  const findingSources = missing.map<FindingSource>((rule) => ({
    severity: "high",
    evidence: reportedFindingLabels(SETTINGS, rule),
  }));
  const sources = overrideSources(local, live);
  findingSources.push(...sources);
  const located = sources.filter(({ evidence }) => evidence.status === "located").length;
  return {
    ...fail(
      `${missing.length} of kit's deny rule(s) missing from ${SETTINGS}: ${missing.join(", ")}${allowed}`,
    ),
    hasFindings: true,
    findingSources,
    expectedReportedFindingCount: findingSources.length - located,
    ...(located > 0 && { expectedLocatedFindingCount: located }),
  };
}

function localOverrideReport(cwd: string, missing: string[]) {
  const local = readSettings(resolve(cwd, LOCAL)).text;
  const localLists = local === undefined ? null : permissionListsOf(local);
  const overrides = allowsOverridingKitDeny(localLists?.allow ?? []);
  const live = overrides.filter((o) => missing.includes(o.deny));
  return { local, overrides, live };
}

/** The row. `cwd` is the governed root. */
export async function checkKitDenyRules(cwd: string = process.cwd()): Promise<SecurityCheckResult> {
  const { text, unavailable } = readSettings(resolve(cwd, SETTINGS));
  const lists = text === undefined ? null : permissionListsOf(text);
  const setUp =
    existsSync(denyRulesMarkerPath(cwd)) || heldKitDenyRules(lists?.deny ?? []).length > 0;
  if (!setUp) {
    const detail = "kit agent-config has not written deny rules in this checkout";
    return { category: "exposure", name: NAME, status: "skip", detail };
  }
  if (unavailable) {
    return coverageFailure(
      `${SETTINGS} could not be read, so kit cannot verify the deny rules`,
      "unavailable",
    );
  }
  if (text !== undefined && lists === null) {
    return coverageFailure(
      `${SETTINGS} does not parse as a JSON object, so none of kit's deny rules apply`,
      "malformed",
    );
  }
  const missing = missingKitDenyRules(lists?.deny ?? []);
  const { local, overrides, live } = localOverrideReport(cwd, missing);
  if (missing.length > 0) return missingRuleFailure(missing, live, local);
  const inert =
    overrides.length > 0
      ? `; ${LOCAL} allows ${describeOverrides(overrides)}, inert while the deny rules stay`
      : "";
  return {
    category: "exposure",
    name: NAME,
    status: "pass",
    detail: `all ${KIT_DENY_RULES.length} kit deny rules present in ${SETTINGS}${inert}`,
  };
}
