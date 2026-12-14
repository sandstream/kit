/**
 * Read-only status/inspection commands, extracted from cli.ts (5.0-alpha
 * god-module split). `kit status`, `health`, `ingest`, `supply-chain`,
 * `agent-audit`, `whoami`, `version` — all independent leaves (no cross-cluster
 * cmd* calls), each returning a boolean verdict for the COMMANDS dispatch table.
 */
import { existsSync } from "node:fs";
import { c } from "../utils/colors.js";
import { hasFlag, flagValue } from "../utils/flags.js";
import { loadConfig, type kitConfig } from "../config.js";
import { resolveConfigPath, buildHealthCtx } from "../cli-shared.js";
import { resolveMode, modeScore } from "../setup-modes.js";
import { quickSubsystems } from "../statusline.js";
import { gatherStatus } from "../status.js";
import { withGovernance } from "../governance-middleware.js";
import { KIT_VERSION } from "../cli-checks-shared.js";

export async function cmdStatus(): Promise<boolean> {
  const items = await gatherStatus();
  if (hasFlag(process.argv, "--json")) {
    console.log(JSON.stringify(items, null, 2));
    return true;
  }
  const done = items.filter((i) => i.ok).length;
  console.log(`${c.bold}kit status${c.reset}  ${c.dim}${done}/${items.length} set up${c.reset}`);
  // Mode-aware score: how many of the active mode's expected subsystems are in place.
  let cfgMode: string | undefined;
  try {
    cfgMode = (await loadConfig(resolveConfigPath())).setup?.mode;
  } catch {
    /* no/invalid .kit.toml */
  }
  const { profile } = resolveMode(flagValue(process.argv, "--mode"), cfgMode);
  const ms = modeScore(profile, quickSubsystems(process.cwd()));
  const nextGaps = ms.gaps
    .map((g) => g.next)
    .filter(Boolean)
    .slice(0, 3)
    .join(", ");
  console.log(
    `${c.dim}mode ${c.reset}${c.bold}${profile.mode}${c.reset}${c.dim}: ${ms.done}/${ms.total} subsystems${ms.gaps.length ? ` — next: ${nextGaps}` : " ✓"}${c.reset}\n`,
  );
  for (const item of items) {
    const mark = item.ok ? `${c.green}✓${c.reset}` : `${c.yellow}○${c.reset}`;
    const hint = !item.ok && item.hint ? `  ${c.dim}→ ${item.hint}${c.reset}` : "";
    console.log(`  ${mark} ${item.label}  ${c.dim}${item.detail}${c.reset}${hint}`);
  }
  return true;
}

export async function cmdHealth(): Promise<boolean> {
  const jsonMode = hasFlag(process.argv, "--json");
  const config = await loadConfig(resolveConfigPath());

  return await withGovernance(
    config,
    { operation: "health", operationType: "read", metadata: {} },
    async () => {
      const { runHealth, selectSensors, defaultHealthDeps, formatHealth, healthOk } =
        await import("../health.js");
      const { syncHealthFindings } = await import("../health-track.js");

      const ctx = await buildHealthCtx(config);

      const sensors = selectSensors(ctx);
      const findings = await runHealth(ctx, sensors, defaultHealthDeps);
      await syncHealthFindings(findings); // mirror red into PAL (fail-open)

      if (jsonMode) {
        const ok = healthOk(findings);
        console.log(JSON.stringify({ ok, findings }, null, 2));
        return ok;
      }

      const { lines, redCount, nonGreenCount } = formatHealth(findings);
      console.log(`${c.bold}kit health${c.reset}  ${c.dim}${sensors.length} sensor(s)${c.reset}`);
      if (findings.length === 0) {
        console.log(`  ${c.dim}no connected external systems detected${c.reset}`);
      }
      for (const line of lines) {
        const color = line.startsWith("✗") ? c.red : line.startsWith("?") ? c.yellow : c.green;
        console.log(`  ${color}${line}${c.reset}`);
      }
      if (nonGreenCount > 0) {
        console.log(`${c.red}${nonGreenCount} not green (${redCount} red)${c.reset}`);
      }
      return nonGreenCount === 0;
    },
  );
}

export { cmdIngest } from "./ingest.js";

export async function cmdSupplyChain(): Promise<boolean> {
  const jsonMode = hasFlag(process.argv, "--json");
  // Config-free: supply-chain triage is project-agnostic (it reads the lockfile,
  // not .kit.toml), so a missing config is not an error — mirror `kit scan`.
  const config = existsSync(resolveConfigPath())
    ? await loadConfig(resolveConfigPath())
    : ({} as kitConfig);
  const scopes = config.supply_chain?.internal_scopes ?? [];
  const { runSupplyChain } = await import("../supply-chain.js");
  const results = runSupplyChain(process.cwd(), scopes);
  const fails = results.filter((r) => r.status === "fail").length;

  if (jsonMode) {
    console.log(JSON.stringify({ ok: fails === 0, results }, null, 2));
    return fails === 0;
  }

  console.log(`${c.bold}kit supply-chain${c.reset}`);
  for (const r of results) {
    const mark =
      r.status === "fail"
        ? `${c.red}✗${c.reset}`
        : r.status === "warn"
          ? `${c.yellow}!${c.reset}`
          : r.status === "skip"
            ? `${c.dim}−${c.reset}`
            : `${c.green}✓${c.reset}`;
    console.log(`  ${mark} ${r.name}  ${c.dim}${r.detail}${c.reset}`);
    if (r.suggestion) console.log(`      ${c.dim}${r.suggestion}${c.reset}`);
  }
  if (fails > 0) console.log(`${c.red}${fails} fail${c.reset}`);
  return fails === 0;
}

/** A skip row (something kit did not read) is not a pass, so it does not get a check mark. */
function auditMark(status: string): string {
  if (status === "fail") return `${c.red}✗${c.reset}`;
  if (status === "warn") return `${c.yellow}!${c.reset}`;
  return status === "skip" ? `${c.dim}-${c.reset}` : `${c.green}✓${c.reset}`;
}

export async function cmdAgentAudit(): Promise<boolean> {
  const jsonMode = hasFlag(process.argv, "--json");
  const drift = await import("../user-surface-drift.js");
  const { homedir } = await import("node:os");
  if (hasFlag(process.argv, "--accept-user-surfaces")) {
    const n = drift.acceptUserSurfaces(homedir(), process.env);
    console.log(`kit agent-audit: accepted ${n} user-level agent file(s) as the baseline`);
    return true;
  }
  const ledgerMod = await import("../agent-rule-ledger.js");
  if (hasFlag(process.argv, ledgerMod.ACCEPT_RULES_FLAG)) {
    const n = ledgerMod.acceptRules(process.cwd(), homedir(), process.env);
    console.log(`kit agent-audit: accepted ${n} agent rule(s) as the baseline`);
    return true;
  }
  const { isReadOnlyMode } = await import("../read-only-mode.js");
  const { checkFindingEvidence } = await import("../check-finding-evidence.js");
  const { runAgentAudit } = await import("../agent-audit.js");
  const { runFolderOpenAudit } = await import("../agent-folder-open.js");
  const { runAgentTrifecta } = await import("../agent-trifecta.js");
  const { runAgentPreload } = await import("../agent-preload.js");
  const { runAgentEndpoint } = await import("../agent-endpoint.js");
  const { runUserAgentAudit } = await import("../agent-audit-user.js");
  const { runAgentSkillPosture } = await import("../agent-skill-posture.js");
  const { runCodexApprovals } = await import("../agent-codex-approvals.js");
  const { runCodexWorkspace } = await import("../agent-codex-workspace.js");
  const { runT3Audit } = await import("../agent-audit-t3.js");
  const { claudeSandboxNetworkRow } = await import("../claude-sandbox-network.js");
  const { runClaudeDesktopAudit } = await import("../agent-audit-claude-desktop.js");
  const { checkClineAutoApprove } = await import("../check-cline-auto-approve.js");
  const { unreadSurfaceRows } = await import("../agent-unread-surfaces.js");
  const { mcpMountRows } = await import("../mcp-mounts.js");
  const allowedModelEndpoints = (
    await loadConfig(resolveConfigPath()).catch(() => ({}) as kitConfig)
  ).policy?.allowed_model_endpoints;
  const rows = [
    ...runAgentAudit(process.cwd()),
    ...runFolderOpenAudit(process.cwd()),
    ...runUserAgentAudit(process.cwd(), homedir(), process.env),
    ...runClaudeDesktopAudit(homedir(), process.env),
    ...drift.userSurfaceDriftRows(homedir(), process.env, !isReadOnlyMode()),
    ...runAgentTrifecta(process.cwd(), homedir()),
    ...runCodexApprovals(process.cwd(), homedir(), process.env),
    ...runCodexWorkspace(process.cwd(), homedir(), process.env),
    ...runAgentPreload(process.cwd(), homedir(), process.env),
    ...runAgentEndpoint(process.cwd(), homedir(), process.env, allowedModelEndpoints),
    ...runAgentSkillPosture(process.cwd(), homedir(), process.env),
    ...runT3Audit(process.cwd(), homedir(), process.env),
    ...[claudeSandboxNetworkRow(process.cwd())].filter((r) => r.status !== "skip"),
    ...checkClineAutoApprove(homedir(), process.env),
    ...unreadSurfaceRows(process.cwd(), homedir(), process.env),
    // Live MCP filesystem mounts (Linux only): their tools run as plain executables.
    ...mcpMountRows(),
  ];
  const ledger = ledgerMod.runRuleLedger(process.cwd(), homedir(), process.env, {
    record: !isReadOnlyMode(),
  });
  const results = [...rows, ...ledger.results].map(checkFindingEvidence);
  const fails = results.filter((r) => r.status === "fail").length;

  if (jsonMode) {
    const { rows: rules, read, notCovered } = ledger;
    console.log(
      JSON.stringify({ ok: fails === 0, results, rules, ledger: { read, notCovered } }, null, 2),
    );
    return fails === 0;
  }

  console.log(
    `${c.bold}kit agent-audit${c.reset}  ${c.dim}agent/MCP configs + hooks + risky grants and writes${c.reset}`,
  );
  for (const r of results) {
    console.log(`  ${auditMark(r.status)} ${r.name}  ${c.dim}${r.detail}${c.reset}`);
    if (r.suggestion) console.log(`      ${c.dim}${r.suggestion}${c.reset}`);
  }
  for (const line of ledgerMod.ledgerLines(ledger)) console.log(`  ${c.dim}${line}${c.reset}`);
  if (fails > 0) console.log(`${c.red}${fails} fail${c.reset}`);
  return fails === 0;
}

export { cmdWhoami } from "./whoami.js";

export function cmdVersion(): boolean {
  console.log(KIT_VERSION);
  return true;
}
