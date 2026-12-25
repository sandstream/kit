// `kit audit` commands — extracted from cli.ts (split step 4).
import { readSecretAuditEvents, groupBySecret, summarize, exposureAt } from "../audit-secrets.js";
import { readAuditLog, type ChainVerifyResult, type SignatureVerifyResult } from "../audit.js";
import type { AnchorVerifyResult, AnchorVerdict } from "../audit-anchor.js";
import { canonicalAuditLogPath } from "../audit-log-path.js";
import { resolve } from "node:path";
import { printAuditTable } from "../output.js";
import { loadConfig } from "../config.js";
import { resolveConfigPath } from "../cli-shared.js";
import { c } from "../utils/colors.js";
import { hasFlag, flagValue, flagInt } from "../utils/flags.js";
import { sanitizeDisplayText } from "../display-text.js";
import { cmdAuditSession } from "./audit-session.js";
import { cmdAuditTranscripts } from "./audit-transcripts.js";
import { CONTAIN_BEFORE_REVOKE } from "../contain-before-revoke.js";

/** Key names `[deploy.<target>]` declares in any environment, or none when it declares nothing. */
async function declaredAt(target: string): Promise<string[]> {
  try {
    const deploy = (await loadConfig(resolveConfigPath())).deploy as
      Record<string, { environments?: Record<string, { required?: string[] }> }> | undefined;
    const envs = deploy?.[target]?.environments ?? {};
    return Object.values(envs).flatMap((e) => e.required ?? []);
  } catch {
    return [];
  }
}

/** `kit audit secrets --target <name>`: what kit put on one platform, as a rotation checklist. */
async function cmdAuditSecretsTarget(target: string, args: string[]): Promise<boolean> {
  // A breach question covers everything ever pushed, so the window is unlimited unless asked.
  const since = flagInt(args, "--since-days", 36_500);
  const events = await readSecretAuditEvents(process.cwd(), since > 0 ? since : 36_500);
  const x = exposureAt(events, target, await declaredAt(target));
  if (hasFlag(args, "--json")) {
    console.log(JSON.stringify(x, null, 2));
    return true;
  }
  console.log(
    `${c.bold}${c.cyan}kit audit secrets --target ${target}${c.reset}\n${c.dim}Keys kit recorded writing to ${target} (names only; never values).${c.reset}\n`,
  );
  for (const p of x.pushed)
    console.log(
      `  ${c.red}rotate${c.reset} ${c.bold}${p.key}${c.reset}  ${c.dim}last ${p.lastPushed.slice(0, 19)} via ${p.operations.join(", ")}${c.reset}`,
    );
  for (const a of x.attempted)
    console.log(
      `  ${c.yellow}check${c.reset}  ${c.bold}${a.key}${c.reset}  ${c.dim}every recorded write failed (last ${a.lastAttempt.slice(0, 19)}); it may still have reached ${target}${c.reset}`,
    );
  for (const k of x.declaredOnly)
    console.log(
      `  ${c.yellow}check${c.reset}  ${c.bold}${k}${c.reset}  ${c.dim}declared in [deploy.${target}] with no recorded write: set there some other way${c.reset}`,
    );
  if (x.pushed.length + x.attempted.length + x.declaredOnly.length === 0)
    console.log(
      `  ${c.dim}No recorded write to ${target} and no [deploy.${target}] names.${c.reset}`,
    );
  console.log(
    `\n${c.dim}Writes are recorded by kit releases after 7.2.2 (secrets propagate, sync, rotate, migrate, onecli). Anything pushed before that, or by hand, is not in this list.${c.reset}\n${c.yellow}!${c.reset} ${CONTAIN_BEFORE_REVOKE}`,
  );
  return true;
}

/** `--since <ISO>` asks one question of the verified chain (audit-secrets-query.ts); else the view. */
async function cmdAuditSecretsOrQuery(): Promise<boolean> {
  const args = process.argv.slice(4); // after "audit secrets"
  if (!args.some((a) => a === "--since" || a.startsWith("--since="))) return cmdAuditSecrets();
  const { cmdAuditSecretsQuery } = await import("./audit-secrets-query.js");
  return cmdAuditSecretsQuery(args, await resolveAuditLogPath());
}

async function cmdAuditSecrets(): Promise<boolean> {
  const args = process.argv.slice(4); // after "audit secrets"
  const target = flagValue(args, "--target");
  if (target) return cmdAuditSecretsTarget(target, args);
  // NaN-guard: a non-numeric --since-days would make the cutoff NaN, so the time-window filter
  // silently no-ops and ALL events are returned (wrong output, no error). `flagInt` already falls
  // back on an unparsable value; the `> 0` test additionally rejects 0 and negatives.
  const sinceRaw = flagInt(args, "--since-days", 30);
  const sinceDays = sinceRaw > 0 ? sinceRaw : 30;
  const keyFilter = flagValue(args, "--key");
  const jsonMode = hasFlag(args, "--json");

  const events = await readSecretAuditEvents(process.cwd(), sinceDays);
  const { reports, unattributed } = groupBySecret(events);
  const filteredReports = keyFilter ? reports.filter((r) => r.key === keyFilter) : reports;
  const summary = summarize(filteredReports, sinceDays);

  if (jsonMode) {
    console.log(JSON.stringify({ summary, reports: filteredReports, unattributed }, null, 2));
    return true;
  }

  console.log(
    `${c.bold}${c.cyan}kit audit secrets${c.reset}  ${c.dim}(last ${sinceDays}d)${c.reset}`,
  );
  console.log(`${c.dim}${"─".repeat(50)}${c.reset}\n`);

  if (events.length === 0) {
    console.log(`${c.dim}No secret-related events in audit log (.kit-audit.jsonl).${c.reset}\n`);
    return true;
  }

  console.log(
    `${c.bold}${summary.totalEvents}${c.reset} event(s) across ${c.bold}${summary.keyCount}${c.reset} key(s)`,
  );
  if (summary.topKey) {
    console.log(
      `${c.dim}Most touched: ${c.bold}${summary.topKey.key}${c.reset}${c.dim} (${summary.topKey.count} events)${c.reset}`,
    );
  }
  console.log();

  for (const r of filteredReports.slice(0, 20)) {
    console.log(`${c.bold}${r.key}${c.reset}  ${c.dim}(${r.events.length} events)${c.reset}`);
    for (const e of r.events.slice(-10)) {
      const icon = e.success ? `${c.green}✓${c.reset}` : `${c.red}✗${c.reset}`;
      const ts = e.timestamp.slice(0, 19);
      const agent = e.agent ? `[${e.agent}]` : "";
      const detail = e.detail ? `  ${c.dim}${e.detail}${c.reset}` : "";
      console.log(`  ${icon} ${ts}  ${e.operation}  ${c.dim}${agent}${c.reset}${detail}`);
    }
    if (r.events.length > 10) {
      console.log(`  ${c.dim}… ${r.events.length - 10} earlier events truncated${c.reset}`);
    }
    console.log();
  }

  if (!keyFilter && unattributed.length > 0) {
    console.log(
      `${c.dim}+ ${unattributed.length} event(s) couldn't be tied to a specific key. Use ${c.bold}--json${c.reset}${c.dim} for the full set.${c.reset}\n`,
    );
  }

  return true;
}

/** Resolve the configured audit log file (absolute path), defaulting to ./.kit-audit.jsonl. */
async function resolveAuditLogPath(): Promise<string> {
  let logFile = ".kit-audit.jsonl";
  try {
    const config = await loadConfig(resolveConfigPath());
    if (config.governance?.audit?.log_file) logFile = config.governance.audit.log_file;
  } catch {
    /* default */
  }
  return resolve(process.cwd(), logFile);
}

/**
 * `kit audit verify --all` - the union view over every audit log this machine has
 * sealed, not just the one in `cwd`.
 *
 * Why it exists: `kit audit verify` is correct for one working tree, and a git
 * worktree is a distinct working tree, so N trees produce N green verdicts and no
 * whole-machine answer (#470). `~/.kit/audit-anchor.json` already keyed the tip per
 * log path across every tree; nothing enumerated it.
 *
 * `missing` (log path gone) and `stalled` (log there, entries past its seal) print as
 * distinct outcomes. In strict mode, some logs may be missing if at least one
 * log verifies. Required external verification checks every indexed log.
 */
async function cmdAuditVerifyAll(
  strict: boolean,
  jsonMode: boolean,
  requireExternal: boolean,
): Promise<boolean> {
  const { listAnchoredLogs, tryReadAuditAnchorKey, anchorRecordPath } =
    await import("../audit-anchor.js");
  const { verifyAnchoredLogs, readLogForUnion } = await import("../audit-anchor-all.js");

  const inputs = await listAnchoredLogs();
  const key = await tryReadAuditAnchorKey();
  const report = await verifyAnchoredLogs(inputs, key, readLogForUnion, {
    strict,
    requireExternal,
  });

  if (jsonMode) {
    console.log(JSON.stringify({ anchorRecord: anchorRecordPath(), ...report }, null, 2));
    return report.ok;
  }

  console.log(`${c.bold}${c.cyan}kit audit verify --all${c.reset}`);
  console.log(`${c.dim}${anchorRecordPath()}${c.reset}`);
  console.log(`${c.dim}${"─".repeat(50)}${c.reset}`);

  if (report.reason === "no-anchors") {
    const message =
      "This machine has sealed no audit log yet. Nothing to verify. Run 'kit audit anchor' in a repo with an audit log.";
    if (report.ok) console.warn(`${c.yellow}! ${message}${c.reset}`);
    else console.error(`${c.red}✗ ${message}${c.reset}`);
    return report.ok;
  }

  // Findings first, attrition last: the ordering IS the readability fix.
  const order = ["failed", "stalled", "verified", "missing"] as const;
  for (const outcome of order) {
    for (const r of report.results.filter((x) => x.outcome === outcome)) {
      const icon =
        outcome === "failed"
          ? `${c.red}✗`
          : outcome === "stalled"
            ? `${c.yellow}!`
            : outcome === "verified"
              ? `${c.green}✓`
              : `${c.dim}·`;
      const label = outcome.padEnd(8);
      console.log(
        `  ${icon} ${label}${c.reset} ${r.logPath}\n      ${c.dim}${r.detail}: ${r.message}${c.reset}`,
      );
    }
  }

  const k = report.counts;
  const summary = `${inputs.length} anchored log(s): ${k.verified} verified · ${k.stalled} stalled · ${k.missing} missing · ${k.failed} failed`;
  const message =
    report.reason === "all-logs-missing"
      ? `${summary}. All anchored logs are missing. Nothing to verify.`
      : summary;
  console.log();
  const unverifiedExternal = report.results.filter(
    (row) => row.externalVerification?.status === "unverified",
  ).length;
  if (!report.ok) {
    console.error(`${c.red}✗ ${message}${c.reset}`);
  } else if (report.reason === "all-logs-missing") {
    console.warn(`${c.yellow}! ${message}${c.reset}`);
  } else if (k.stalled === 0 && unverifiedExternal === 0) {
    console.log(`${c.green}✓ ${summary}${c.reset}`);
  } else {
    // Exits 0 by the same policy `decideAnchorVerdict` applies to one tree: an
    // unsealed tail warns, and fails under --strict / require_anchor.
    console.warn(
      `${c.yellow}! ${summary}${c.reset}  ${c.dim}(stalled seals: ${k.stalled}; unverified external receipts: ${unverifiedExternal})${c.reset}`,
    );
  }
  return report.ok;
}

/** Diagnostic summaries contain no event payloads or external receipt tokens. */
interface AuditVerifyReport {
  ok: boolean;
  logPath: string;
  chain: ChainVerifyResult | null;
  signatures: (SignatureVerifyResult & { revoked: number }) | null;
  anchor: (Omit<AnchorVerifyResult, "externalReceipt"> & { verdict: AnchorVerdict }) | null;
  reason?: string;
}

function printAuditVerifyReport(report: AuditVerifyReport): boolean {
  console.log(JSON.stringify(report, null, 2));
  return report.ok;
}

/** Verify the anchor and its external receipt. Text output is optional. */
async function verifyAnchorStage(
  logPath: string,
  content: string,
  opts: { strict: boolean; requireExternal: boolean; jsonMode: boolean },
): Promise<NonNullable<AuditVerifyReport["anchor"]>> {
  const {
    readAnchorRecord,
    tryReadAuditAnchorKey,
    verifyAgainstAnchor,
    hasAnyAnchoredLogs,
    decideAnchorVerdict,
  } = await import("../audit-anchor.js");
  const anchor = await readAnchorRecord(logPath);
  const key = await tryReadAuditAnchorKey();
  const a = verifyAgainstAnchor(content, anchor, key);
  if (anchor?.external && a.status === "anchored-ok") {
    const { verifyExternalAnchor } = await import("../audit-external.js");
    a.externalVerification = await verifyExternalAnchor(logPath, anchor);
  }
  const machineHasAnchors = await hasAnyAnchoredLogs();
  const verdict = decideAnchorVerdict({
    result: a,
    strict: opts.strict,
    machineHasAnchors,
    requireExternal: opts.requireExternal,
  });
  if (!opts.jsonMode) {
    if (verdict.level === "ok") {
      console.log(`${c.green}✓ ${verdict.message}${c.reset}`);
    } else if (verdict.level === "warn") {
      console.warn(`${c.yellow}! ${verdict.message}${c.reset}`);
    } else {
      console.error(`${c.red}✗ HMAC anchor FAILED: ${verdict.message}${c.reset}`);
    }
  }
  // Receipt tokens are evidence inputs, not diagnostic output.
  const { externalReceipt: _receipt, ...summary } = a;
  return { ...summary, verdict };
}

/** Report a missing or empty log. See `nothingVerified` for the rule. */
async function reportNothingVerified(
  report: AuditVerifyReport,
  kind: "missing" | "empty",
  opts: { failClosed: boolean; jsonMode: boolean },
): Promise<boolean> {
  const { nothingVerified } = await import("../audit-verify-empty.js");
  const { hasAnyAnchoredLogs } = await import("../audit-anchor.js");
  const outcome = nothingVerified(
    kind,
    report.logPath,
    opts.failClosed || (await hasAnyAnchoredLogs()),
  );
  if (opts.jsonMode) {
    report.ok = outcome.ok;
    report.reason = outcome.reason;
    return printAuditVerifyReport(report);
  }
  if (outcome.ok) console.warn(`${c.yellow}! ${outcome.message}${c.reset}`);
  else console.error(`${c.red}✗ ${outcome.message}${c.reset}`);
  return outcome.ok;
}

/**
 * `kit audit verify` - verify the keyless hash chain, then the external HMAC
 * anchor (key + sealed count) when one exists. See audit-anchor.ts for the
 * threat boundary (only a reader of the 0600 key can forge; a same-UID attacker
 * requires independently protected verification, authority trust and a current checkpoint).
 *
 * Fail-closed mode (`--strict` or `[governance.audit].require_anchor = true`,
 * and implicitly once this machine has anchored ANY log) turns an unanchored
 * log, an unreadable key, an unsealed tail, and a rotated key into hard
 * failures, so a project-writable `log_file` cannot silently point verify at a
 * forged, never-anchored file and pass. #fix2 #fix3 #fix4
 */
async function cmdAuditVerify(): Promise<boolean> {
  const { verifyAuditChain } = await import("../audit.js");
  const { readFile } = await import("node:fs/promises");
  const args = process.argv.slice(3);
  const jsonMode = hasFlag(args, "--json");
  const strictFlag = hasFlag(args, "--strict");
  const requireExternal = hasFlag(args, "--require-external");
  let requireAnchor = false;
  try {
    const config = await loadConfig(resolveConfigPath());
    requireAnchor = config.governance?.audit?.require_anchor === true;
  } catch {
    /* default: not required */
  }
  // The union view answers for the machine, so it must run BEFORE this function
  // resolves a cwd-relative log — "no log here" is not an answer to "--all".
  if (hasFlag(args, "--all")) {
    return cmdAuditVerifyAll(strictFlag || requireAnchor, jsonMode, requireExternal);
  }
  const logPath = await resolveAuditLogPath();
  const report: AuditVerifyReport = {
    ok: false,
    logPath,
    chain: null,
    signatures: null,
    anchor: null,
  };
  const fail = { failClosed: strictFlag || requireAnchor || requireExternal, jsonMode };
  let content: string;
  try {
    content = await readFile(canonicalAuditLogPath(logPath), "utf-8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return reportNothingVerified(report, "missing", fail);
    }
    report.reason = "audit log could not be read; nothing verified";
    if (jsonMode) return printAuditVerifyReport(report);
    console.error(`${c.red}✗ Cannot read the audit log at ${logPath}.${c.reset}`);
    return false;
  }
  // An empty log is its own outcome. "Chain intact, 0 entries" would report a log that
  // was emptied in the same words as a log that verifies.
  if (content.trim().length === 0) return reportNothingVerified(report, "empty", fail);
  const r = verifyAuditChain(content);
  report.chain = r;
  if (!r.ok) {
    if (jsonMode) return printAuditVerifyReport(report);
    console.error(
      `${c.red}✗ audit chain BROKEN at entry ${r.brokenAt}: ${r.reason}${c.reset}  ${c.dim}(verified ${r.entries} entries before the break)${c.reset}`,
    );
    return false;
  }
  if (!jsonMode)
    console.log(`${c.green}✓ audit chain intact${c.reset}  ${c.dim}${r.entries} entries${c.reset}`);

  report.signatures = await verifySignatureStage(content, jsonMode);
  if (!report.signatures.ok) return jsonMode ? printAuditVerifyReport(report) : false;
  report.anchor = await verifyAnchorStage(logPath, content, {
    strict: strictFlag || requireAnchor,
    requireExternal,
    jsonMode,
  });
  report.ok = report.anchor.verdict.ok;
  return jsonMode ? printAuditVerifyReport(report) : report.ok;
}

function printSignatureSummary(s: SignatureVerifyResult): void {
  if (s.invalid > 0) {
    console.error(
      `${c.red}✗ ${s.invalid} signed entr${s.invalid === 1 ? "y has" : "ies have"} an INVALID signature (forged/tampered)${c.reset}`,
    );
  }
  const parts = [`${s.verified}/${s.signed} signatures verified`];
  if (s.unverifiable > 0) parts.push(`${s.unverifiable} from unknown key(s)`);
  if (s.unsigned > 0) parts.push(`${s.unsigned} unsigned`);
  const icon = s.ok ? `${c.green}✓` : `${c.red}✗`;
  console.log(`${icon} identity signatures${c.reset}  ${c.dim}${parts.join(", ")}${c.reset}`);
}

async function verifySignatureStage(
  content: string,
  jsonMode: boolean,
): Promise<NonNullable<AuditVerifyReport["signatures"]>> {
  // Identity-signature layer (orthogonal to the chain): proves WHO produced each
  // entry, not just that nothing was edited. Best-effort attribution — entries
  // signed by a locally-known key verify; unsigned (legacy/keyless) and entries
  // signed by an unknown key are reported but do not fail verify. A FORGED
  // signature (invalid > 0) is a hard failure.
  const { verifyAuditSignatures } = await import("../audit.js");
  const { localPublicKeys, revokedKids, localRevocationAuthorities } =
    await import("../identity.js");
  const { policySignersMap } = await import("../policy-trust.js");
  const trust = localPublicKeys();
  const s = verifyAuditSignatures(content, (kid) => trust.get(kid) ?? null);
  let revokedSigs = 0;
  if (s.signed > 0) {
    if (!jsonMode) printSignatureSummary(s);
    // Revocation note (kit panic): entries signed by a now-revoked key are still
    // valid HISTORICAL evidence (the signature was good when made), but that key
    // is no longer trusted for NEW signatures. Surface it; don't fail on it.
    // Only AUTHORITATIVE revocations count — a bare existence check would let a
    // writer-only attacker plant a line and forge a "signed by a REVOKED key /
    // kit panic" alarm (integrity-signal DoS). Use the same authority model as
    // policy/rbac: self-revoke, this machine's local root, or an org anchor signer.
    const orgSigners = policySignersMap(process.cwd());
    const revoked = revokedKids(
      new Map([...trust, ...orgSigners]),
      new Set([...localRevocationAuthorities(), ...orgSigners.keys()]),
    );
    if (revoked.size === 0) return { ...s, revoked: 0 };
    for (const line of content.split("\n")) {
      if (!line.trim()) continue;
      try {
        const o = JSON.parse(line) as { kid?: unknown };
        if (typeof o.kid === "string" && revoked.has(o.kid)) revokedSigs++;
      } catch {
        /* chain verifier already covers unparseable lines */
      }
    }
    if (!jsonMode && revokedSigs > 0) {
      console.warn(
        `${c.yellow}! ${revokedSigs} entr${revokedSigs === 1 ? "y" : "ies"} signed by a REVOKED key${c.reset} ${c.dim}(valid as history; key no longer trusted for new signatures — kit panic)${c.reset}`,
      );
    }
  } else if (!jsonMode && s.unsigned > 0) {
    console.log(
      `${c.dim}· no identity signatures (${s.unsigned} keyless entries — run \`kit identity\` to start signing)${c.reset}`,
    );
  }

  return { ...s, revoked: revokedSigs };
}

/**
 * `kit audit anchor` - seal the current log with the machine-local HMAC key so
 * a later key-less rewrite or truncation is detectable by `kit audit verify`.
 */
async function cmdAuditAnchor(): Promise<boolean> {
  const { verifyAuditChain } = await import("../audit.js");
  const { anchorAuditLog } = await import("../audit-anchor.js");
  const { readFile } = await import("node:fs/promises");
  const logPath = await resolveAuditLogPath();
  let content: string;
  try {
    content = await readFile(logPath, "utf-8");
  } catch {
    console.error(`${c.dim}no audit log at ${logPath}; nothing to anchor${c.reset}`);
    return true;
  }
  // Refuse to seal a broken chain: the anchor must vouch for a sound log.
  const chain = verifyAuditChain(content);
  if (!chain.ok) {
    console.error(
      `${c.red}✗ refusing to anchor: chain broken at entry ${chain.brokenAt} (${chain.reason})${c.reset}`,
    );
    return false;
  }
  const external = hasFlag(process.argv.slice(3), "--external");
  const acceptRollback = hasFlag(process.argv.slice(3), "--accept-rollback");
  try {
    const rec = await anchorAuditLog(logPath, content, undefined, { external, acceptRollback });
    console.log(
      `${c.green}✓ audit log anchored${c.reset}  ${c.dim}${rec.count} entries sealed (${rec.algo})${c.reset}`,
    );
    if (rec.external) {
      console.log(
        `${c.green}✓ verified external anchor receipt${c.reset}  ${c.dim}${sanitizeDisplayText(rec.external.authority)} @ ${sanitizeDisplayText(rec.external.timestamp)}${c.reset}`,
      );
    } else {
      console.log(
        `${c.dim}Note: a reader of the local HMAC key can forge this seal. External verification requires protected operator commands and an independent checkpoint. See docs/AUDIT_ATTESTATION.md.${c.reset}`,
      );
    }
    return true;
  } catch (err) {
    console.error(`${c.red}✗ could not anchor: ${(err as Error).message}${c.reset}`);
    return false;
  }
}

/** Subcommands dispatched by name; each reads its own flags from argv. */
const AUDIT_SUBCOMMANDS = new Map<string, () => Promise<boolean>>([
  ["secrets", cmdAuditSecretsOrQuery],
  ["transcripts", () => cmdAuditTranscripts()],
  ["session", async () => cmdAuditSession(process.argv.slice(4), await resolveAuditLogPath())],
]);

export async function cmdAudit(): Promise<boolean> {
  const args = process.argv.slice(3);

  // Sub-sub: kit audit secrets [--since-days N] [--key NAME] [--target NAME] [--json],
  // kit audit transcripts --identity [--json] [--fail-on-network] (see AUDIT_SUBCOMMANDS).
  const sub = AUDIT_SUBCOMMANDS.get(args[0]);
  if (sub) return sub();

  // Sub-sub: kit audit verify - keyless chain + external HMAC anchor.
  if (args[0] === "verify") {
    return cmdAuditVerify();
  }

  // Sub-sub: kit audit anchor - seal the log with the machine-local HMAC key.
  if (args[0] === "anchor") {
    return cmdAuditAnchor();
  }

  // Sub-sub: kit audit export [--format cef|syslog|json] — emit for a SIEM
  if (args[0] === "export") {
    const fmt = (flagValue(args, "--format") ?? "cef") as "cef" | "syslog" | "json";
    if (!["cef", "syslog", "json"].includes(fmt)) {
      console.error(`${c.red}unknown --format "${fmt}" (use cef | syslog | json)${c.reset}`);
      return false;
    }
    let exportLog = ".kit-audit.jsonl";
    try {
      const config = await loadConfig(resolveConfigPath());
      if (config.governance?.audit?.log_file) exportLog = config.governance.audit.log_file;
    } catch {
      /* default */
    }
    const { exportAudit } = await import("../audit-export.js");
    const events = await readAuditLog(exportLog, 1_000_000);
    if (events.length === 0) {
      console.error(`${c.dim}no audit log at ${exportLog}${c.reset}`);
      return true;
    }
    process.stdout.write(exportAudit(events, fmt) + "\n");
    return true;
  }

  // Parse --limit N. Via flagInt, NOT a hand-rolled indexOf: `args.indexOf("--limit")` never
  // matches the token `--limit=50`, so the `=` form was silently dropped and the command printed
  // the default 20 entries with exit 0. An operator reviewing an audit trail then reads a
  // truncated log and has no way to know it was truncated.
  const parsedLimit = flagInt(args, "--limit", 20);
  const limit = parsedLimit > 0 ? parsedLimit : 20;

  const operationFilter = flagValue(args, "--operation");

  // Determine log file path (use config if available, else default)
  let logFile = ".kit-audit.jsonl";
  try {
    const config = await loadConfig(resolveConfigPath());
    const govFile = config.governance?.audit?.log_file;
    if (govFile) logFile = govFile;
  } catch {
    // No .kit.toml — use default log file
  }

  let events = await readAuditLog(logFile, limit * 5); // read extra to allow filtering

  if (operationFilter) {
    events = events.filter((e) => e.operation.includes(operationFilter));
  }

  // Apply limit after filter
  events = events.slice(-limit);

  printAuditTable(events);

  if (events.length > 0) {
    console.log();
    console.log(`${c.dim}Showing ${events.length} entries from ${logFile}${c.reset}`);
  }

  return true;
}
