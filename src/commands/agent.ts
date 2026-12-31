/**
 * Agent-facing + governance leaves, extracted from cli.ts (5.0-alpha god-module
 * split): `kit skills`, `agent-config`, `governance`,
 * `team`. Independent leaves (no cross-cluster cmd* calls), each returning a
 * boolean verdict for the COMMANDS dispatch table.
 */
import { homedir } from "node:os";
import { installSessionStartCheck } from "../session-start-gate.js";
import { c } from "../utils/colors.js";
import { hasFlag, flagInt } from "../utils/flags.js";
import { loadConfig } from "../config.js";
import { KIT_FILE, resolveConfigPath } from "../cli-shared.js";
import { checkSkills } from "../check-skills.js";
import {
  writeAgentConfig,
  detectAgentTargets,
  installKitPermissions,
  installCodexKitProfile,
  installAllInstallGates,
  installBrokerGates,
  installLimitsGate,
  installAiderRules,
  loadUserRulesProfile,
} from "../agent-config.js";
import {
  KIT_READ_DENY_RULES,
  describeStrictResult,
  installStrictSettings,
} from "../agent-config-strict.js";
import { agentConfigPlanStep } from "../agent-config-plan.js";
import { describeUserGates, installUserGates, userFloorCoverage } from "../agent-config-user.js";
import { codexProjectLine, codexUserLine } from "../codex-protected-line.js";
import { ensureKitWrapper } from "../kit-wrapper.js";
import { isReadOnlyMode } from "../read-only-mode.js";
import type { GateInstallEntry } from "../agent-config.js";

/** One gate install row, plus any step the user must still take before the agent runs it. */
function printGateInstall({ agent, result }: GateInstallEntry): void {
  if (result.action === "created" || result.action === "updated") {
    const detail = result.detail ? ` (${result.detail})` : "";
    console.log(`    ${c.green}✓${c.reset} ${agent} ${c.dim}→ ${result.file}${detail}${c.reset}`);
  } else if (result.action === "unchanged") {
    console.log(`    ${c.dim}= ${agent} already wired (${result.file})${c.reset}`);
  } else {
    console.log(`    ${c.dim}· ${agent} skipped: ${result.detail ?? result.action}${c.reset}`);
  }
  // A written hook the agent will not run yet (Codex trust): say what the user must do.
  for (const step of result.next ?? []) {
    console.log(`      ${c.yellow}!${c.reset} ${agent}: ${step}`);
  }
}

export async function cmdSkills(): Promise<boolean> {
  const config = await loadConfig(resolveConfigPath());

  if (!config.skills) {
    console.log(`${c.dim}No skills configured in ${KIT_FILE}${c.reset}`);
    return true;
  }

  const registry = config.skills.registry ?? "clawhub";
  console.log(`${c.bold}${c.cyan}Skills${c.reset}  ${c.dim}(registry: ${registry})${c.reset}\n`);

  const results = await checkSkills(config.skills);

  if (results.length === 0) {
    console.log(`${c.dim}No skills listed in ${KIT_FILE}${c.reset}`);
    return true;
  }

  const nameWidth = Math.max(12, ...results.map((r) => r.name.length)) + 2;

  for (const r of results) {
    const icon = r.installed
      ? `${c.green}✓${c.reset}`
      : r.required
        ? `${c.red}✗${c.reset}`
        : `${c.yellow}!${c.reset}`;
    const name = r.name + " ".repeat(Math.max(0, nameWidth - r.name.length));
    const tag = r.required ? `${c.dim}[required]${c.reset}` : `${c.dim}[optional]${c.reset}`;
    const status = r.installed ? `${c.green}installed${c.reset}` : `${c.red}missing${c.reset}`;
    console.log(`  ${icon} ${name} ${tag} ${status}  ${c.dim}${r.versionSpec}${c.reset}`);
  }

  const missing = results.filter((r) => !r.installed);
  if (missing.length > 0) {
    console.log();
    console.log(`${c.bold}To install missing skills:${c.reset}`);
    for (const m of missing) {
      console.log(`  ${c.cyan}openclaw install ${registry}/${m.name}${c.reset}`);
    }
  }

  console.log();
  const requiredMissing = results.filter((r) => r.required && !r.installed);
  return requiredMissing.length === 0;
}

/**
 * The allow rules, then the strict layer Claude Code enforces itself: deny rules for credential
 * dirs, .env* and destructive git, plus the OS sandbox (not on native Windows, where it does not
 * run). A separate function so cmdAgentConfig keeps its baseline-frozen size.
 */
async function installPermissionsAndStrict(): ReturnType<typeof installKitPermissions> {
  const strict = await installStrictSettings();
  console.log(`\n  ${c.bold}Deny rules + sandbox${c.reset} ${c.dim}(Claude Code)${c.reset}`);
  for (const line of describeStrictResult(strict)) console.log(`    ${line}`);
  const net = (await import("../claude-sandbox-network.js")).agentConfigSandboxLine(strict.sandbox);
  if (net) console.log(`    ${net}`);
  if (strict.action === "failed") process.exitCode = 1;
  return installKitPermissions();
}

/**
 * `--broker-gate`: the exec-broker gates for Claude Code (gate-egress + gate-fs) and Codex
 * (gate-egress), then the fetch tools gate-egress cannot read. A function of its own, so
 * cmdAgentConfig keeps its baseline-frozen size.
 */
async function installAndPrintBrokerGates(): Promise<void> {
  console.log(
    `\n  ${c.bold}exec-broker gates${c.reset} ${c.dim}(block network/writes outside the signed [scope]/RoE; fail-closed — declare + sign a scope first with ${c.reset}${c.bold}kit profile sign${c.reset}${c.dim}):${c.reset}`,
  );
  const r = await installBrokerGates();
  if (r.action === "created" || r.action === "updated") {
    console.log(
      `    ${c.green}✓${c.reset} Claude Code ${c.dim}→ ${r.file} (gate-egress + gate-fs)${c.reset}`,
    );
  } else if (r.action === "unchanged") {
    console.log(`    ${c.dim}= Claude Code already wired (${r.file})${c.reset}`);
  } else {
    console.log(`    ${c.dim}· Claude Code skipped: ${r.detail ?? r.action}${c.reset}`);
  }
  const { installBrokerGatesCodex } = await import("../agent-config-codex-egress.js");
  printGateInstall({ agent: "Codex", result: await installBrokerGatesCodex() });
  const net = await import("../agent-config-network.js");
  const domains = await net.installSandboxDomains();
  for (const line of net.describeSandboxDomains(domains)) console.log(`    ${line}`);
  if (domains.action === "failed") process.exitCode = 1;
  const { UNGATED_FETCH_TOOLS } = await import("../broker/fetch-tool.js");
  console.log(`    ${c.yellow}!${c.reset} ${c.dim}${UNGATED_FETCH_TOOLS}.${c.reset}`);
}

/**
 * `kit agent-config --user`: the PreToolUse gates and the secret-read deny rules in
 * ~/.claude/settings.json, and kit's gate-bash in Codex's user config, so both run in every project
 * on this machine. With `--broker-gate`, gate-egress in both files. No project file is touched. The wrapper is refreshed first, as for the project
 * gates, so the hook names `$HOME/.kit/bin/kit` and not a node path.
 */
async function cmdAgentConfigUser(): Promise<boolean> {
  console.log(`${c.bold}${c.cyan}kit agent-config --user${c.reset}`);
  console.log(`${c.dim}${"─".repeat(50)}${c.reset}\n`);
  if (!isReadOnlyMode()) ensureKitWrapper();
  const egress = hasFlag(process.argv, "--broker-gate");
  const result = await installUserGates(homedir(), process.platform, {
    egress,
    env: process.env,
  });
  for (const line of describeUserGates(result)) console.log(`  ${line}`);
  if (result.floor && !isReadOnlyMode()) {
    const { acceptKitUserRules } = await import("../agent-rule-ledger.js");
    const n = acceptKitUserRules(homedir(), process.env, KIT_READ_DENY_RULES);
    if (n > 0)
      console.log(
        `  ${n} deny rule(s) added to the accepted rule baseline: kit check reports one that is removed`,
      );
  }
  const codex = await import("../agent-config-user-codex.js");
  const gate = await codex.installUserCodexGate(homedir(), process.env, { egress });
  console.log(`\n  ${c.bold}Codex${c.reset}`);
  for (const line of codex.describeUserCodexGate(gate)) console.log(`  ${line}`);
  console.log(`\n  ${c.bold}User-level floor per harness${c.reset}`);
  for (const line of userFloorCoverage()) console.log(`  ${line}`);
  printLastLine(codexUserLine(homedir(), process.env));
  return result.action !== "failed" && gate.action !== "failed";
}

/**
 * The `agent-config` handler. `--user` goes to its own function before cmdAgentConfig, whose size
 * is frozen in the baseline (one more line there measured CCN 32 and 136 lines, a fresh finding).
 */
export async function cmdAgentConfigEntry(): Promise<boolean> {
  // Before the plan step: that one prints what would be wired, the opposite of what was asked.
  if (hasFlag(process.argv, "--remove"))
    return (await import("./agent-config-remove.js")).cmdAgentConfigRemove();
  // `--plan` / `--apply <hash>`: show (or check) the settings diff before anything is written.
  const step = await agentConfigPlanStep(process.argv);
  if (step !== "continue") return step === "done";
  if (hasFlag(process.argv, "--user")) return cmdAgentConfigUser();
  const ok = await cmdAgentConfig();
  const { excludeAuditLog } = await import("../audit-log-exclude.js");
  if (!isReadOnlyMode() && (await excludeAuditLog(process.cwd())))
    console.log(`${c.dim}kit's audit log is kept out of commits (.git/info/exclude).${c.reset}`);
  // Opt-in gates, after the defaults; here so cmdAgentConfig keeps its frozen size.
  if (hasFlag(process.argv, "--limits-gate")) await reportLimitsGate();
  if (hasFlag(process.argv, "--portable-gates")) await reportPortableGates();
  printLastLine(codexProjectLine(process.cwd(), homedir(), process.env));
  return ok;
}

/** What the person must still do, last and in bold, so the lines above it do not bury it. */
function printLastLine(line: string | null): void {
  if (line) console.log(`\n${c.yellow}!${c.reset} ${c.bold}${line}${c.reset}`);
}

/** Say what `--portable-gates` wrote (the installers above read the flag themselves). */
async function reportPortableGates(): Promise<void> {
  const { holdsPortableGate } = await import("../portable-gate.js");
  if (!holdsPortableGate(process.cwd())) {
    console.log("portable gates: not written (no Claude Code project here, or read-only mode)");
    return;
  }
  console.log(
    "portable gates: .claude/settings.json holds gate lines that run on any machine with kit. Commit that file. On a machine without kit they refuse every gated tool call and say how to install it.",
  );
}

/** Install `kit gate-limits` (`--limits-gate`) and print a line for it. */
async function reportLimitsGate(): Promise<void> {
  const r = await installLimitsGate(process.cwd(), { all: true });
  const shown =
    r.action === "created" || r.action === "updated"
      ? `${c.green}✓${c.reset} Claude Code ${c.dim}→ ${r.file} (gate-limits)${c.reset}`
      : `${c.dim}· Claude Code ${r.action}: ${r.detail ?? r.file}${c.reset}`;
  console.log(`\n  ${c.bold}limits gate${c.reset}\n    ${shown}`);
}

/** Print one rules-file write; false when it failed. */
function printAgentConfigResult(r: {
  agent: string;
  file: string;
  action: string;
  detail: string;
}): boolean {
  if (r.action === "failed") {
    console.log(`  ${c.red}✗${c.reset} ${r.agent} (${r.file}): ${r.detail}`);
    return false;
  }
  const mark = r.action === "unchanged" ? `${c.dim}=` : `${c.green}✓`;
  const why = r.action === "unchanged" && r.detail.includes(" imports ") ? `: ${r.detail}` : "";
  console.log(`  ${mark}${c.reset} ${r.agent} ${c.dim}→ ${r.file} (${r.action}${why})${c.reset}`);
  return true;
}

async function cmdAgentConfig(): Promise<boolean> {
  console.log(`${c.bold}${c.cyan}kit agent-config${c.reset}`);
  console.log(`${c.dim}${"─".repeat(50)}${c.reset}\n`);

  const config = await loadConfig(resolveConfigPath()).catch(
    () => ({}) as Awaited<ReturnType<typeof loadConfig>>,
  );
  const userRules = await loadUserRulesProfile(config);
  let failed = false;
  if (userRules.error) {
    failed = true;
    console.log(`  ${c.red}✗${c.reset} user rules: ${userRules.error}`);
  }
  for (const warning of userRules.warnings) {
    console.log(`  ${c.yellow}!${c.reset} user rules: ${warning}`);
  }
  if (userRules.profile) {
    console.log(
      `  ${c.dim}· user rules loaded from ${userRules.profile.source} (${userRules.profile.lineCount} line(s), ${userRules.profile.byteCount} byte(s))${c.reset}`,
    );
  }

  const targets = detectAgentTargets();
  console.log(
    `${c.dim}Teaching ${targets.map((t) => `${c.reset}${c.bold}${t.agent}${c.reset}${c.dim}`).join(", ")} to use kit ` +
      `(managed block in their rules file).${c.reset}\n`,
  );

  const results = await writeAgentConfig(process.cwd(), targets, { userRules: userRules.profile });
  // Aider needs a bespoke installer (CONVENTIONS.md + a `read:` entry in
  // .aider.conf.yml — it auto-reads no rules file), so it's not an AGENT_TARGETS row.
  const aider = await installAiderRules(process.cwd(), userRules.profile);
  if (aider.detail !== "no Aider project detected") results.push(aider);
  for (const r of results) if (!printAgentConfigResult(r)) failed = true;
  // Let the agent actually RUN kit: grant read-only kit commands in
  // .claude/settings.json, so they don't hit the permission wall in auto mode.
  const perms = await installPermissionsAndStrict();
  if (perms.action === "created" || perms.action === "updated") {
    console.log(
      `\n  ${c.green}✓${c.reset} allowed ${c.bold}${perms.added.length}${c.reset} read-only kit command(s) in ${c.dim}${perms.file}${c.reset} ${c.dim}(so the agent can run them without a prompt)${c.reset}`,
    );
  } else if (perms.action === "unchanged") {
    console.log(`\n  ${c.dim}= read-only kit commands already allowed in ${perms.file}${c.reset}`);
  } else if (perms.action === "failed") {
    console.log(`\n  ${c.yellow}!${c.reset} could not update ${perms.file}: ${perms.detail}`);
  }
  // Codex does not expose Claude-style command allowlists. Install a personal
  // profile instead: low-friction workspace automation without committing a risk
  // preference to the repo.
  const codexProfile = await installCodexKitProfile();
  if (codexProfile.action === "created" || codexProfile.action === "updated") {
    console.log(
      `\n  ${c.green}✓${c.reset} installed Codex personal profile ${c.dim}${codexProfile.file}${c.reset} ${c.dim}(use: ${c.reset}${c.bold}codex --profile ${codexProfile.profile}${c.reset}${c.dim})${c.reset}`,
    );
  } else if (codexProfile.action === "unchanged") {
    console.log(
      `\n  ${c.dim}= Codex personal profile already current (${codexProfile.file}; use: codex --profile ${codexProfile.profile})${c.reset}`,
    );
  } else if (codexProfile.action === "skipped") {
    console.log(
      `\n  ${c.dim}· Codex personal profile skipped: ${codexProfile.detail ?? codexProfile.action}${c.reset}`,
    );
  } else if (codexProfile.action === "failed") {
    console.log(
      `\n  ${c.yellow}!${c.reset} could not update Codex personal profile ${codexProfile.file}: ${codexProfile.detail}`,
    );
  }
  // Default-ON: the true blocking gates (PreToolUse hooks) — un-triaged installs
  // and plaintext secrets aimed at .env* are blocked BEFORE they run/land. The
  // rules block above only advises; these enforce. An instruction the agent can
  // ignore is a false green, so enforcement is the default; --no-install-gate
  // opts out (--install-gate is still accepted for backward compatibility).
  if (!hasFlag(process.argv, "--no-install-gate")) {
    console.log(
      `\n  ${c.bold}PreToolUse gates${c.reset} ${c.dim}(block un-triaged installs + plaintext .env* secrets before they happen; --no-install-gate to skip):${c.reset}`,
    );
    for (const entry of await installAllInstallGates()) printGateInstall(entry);
    // The git-hook floor's bootstrap, as a hook instead of a line of prose (#671).
    const start = await installSessionStartCheck();
    const shown = start.action === "skipped" ? `skipped: ${start.detail}` : start.action;
    console.log(
      `    ${c.dim}· Claude Code SessionStart: missing git hooks reported at session start (${shown})${c.reset}`,
    );
    // The block leaves out what a gate enforces, and the gates were wired after it was written.
    await writeAgentConfig(process.cwd(), targets, { userRules: userRules.profile });
  }
  // Opt-in: the exec-broker gates (Pillar 3). NOT default — a wired egress-gate is fail-closed
  // (no verified [scope] ⇒ deny all network), so it's only wanted once the operator has declared
  // + signed a scope/RoE. `--broker-gate` is that deliberate opt-in.
  if (hasFlag(process.argv, "--broker-gate")) await installAndPrintBrokerGates();
  console.log(
    `\n${c.dim}Blocks regenerate in place on re-run; edit outside the markers freely. ` +
      `Mutating kit commands (secrets/fix/hooks) still prompt by design.${c.reset}`,
  );
  console.log(
    `\n${c.bold}Agent support${c.reset} ${c.dim}(what kit wires up per agent):${c.reset}\n` +
      `  ${c.dim}· Memory index: Claude Code, Codex, Cursor, Cline, Gemini, Continue, Amazon Q, Kiro, Factory Droid, Aider, Antigravity, OpenCode${c.reset}\n` +
      `  ${c.dim}· "use kit" rules block: Claude Code, Codex (+ OpenCode, Kiro, Factory Droid via AGENTS.md), Cursor, Cline, Copilot, Gemini CLI, Augment${c.reset}\n` +
      `  ${c.dim}· Config/secret audit (kit agent-audit): Claude Code, Codex, Cursor, OpenCode (+ generic .mcp.json)${c.reset}\n` +
      `  ${c.dim}· Permission allowlist: Claude Code · personal profile: Codex · auto-capture hooks: Claude Code, Codex${c.reset}\n` +
      `  ${c.dim}· Blocking install-gate: Claude Code, Codex, Amazon Q, Kiro, Factory Droid, Augment, Antigravity, Gemini CLI, Cursor (hooks), OpenCode (plugin), Cline (PreToolUse shim), Copilot CLI (preToolUse; a hook timeout fails open); Continue has no gate surface (#146)${c.reset}\n` +
      // pogon (kit-research pogon-vs-kit) and Aider commit outside the agent with --no-verify, and
      // pogon pushes with HUSKY=0: no hook fires, so CI is the floor that still holds.
      `  ${c.dim}Git hooks (${c.reset}${c.bold}kit hooks${c.reset}${c.dim}) are the agent-agnostic floor only for commits that run them: a tool that commits or pushes outside the agent with --no-verify or HUSKY=0 skips them, and then CI's ${c.reset}${c.bold}kit check --category security${c.reset}${c.dim} is the floor. The rules block only advises.${c.reset}`,
  );
  return !failed;
}

export { cmdGovernance } from "./governance.js";

export async function cmdTeam(): Promise<boolean> {
  const subcommand = process.argv[3];
  const args = process.argv.slice(4);

  if (!subcommand || subcommand === "--help" || subcommand === "-h") {
    console.log(`${c.bold}kit team${c.reset} — manage team members and permissions\n`);
    console.log(`${c.bold}Usage:${c.reset}`);
    console.log(`  kit team create <name>                 Create new team`);
    console.log(`  kit team invite <email> --role=<role>  Invite user to team`);
    console.log(`  kit team members list                  List team members`);
    console.log(`  kit team member remove <email>         Remove team member`);
    console.log(`  kit team audit log [--limit=N]         View audit logs\n`);
    console.log(`${c.dim}Roles: owner, admin, developer, guest${c.reset}`);
    return true;
  }

  try {
    switch (subcommand) {
      case "create": {
        const name = args[0];
        if (!name) {
          console.error(`${c.red}Error: team name required${c.reset}`);
          return false;
        }

        // Placeholder: would need user context from auth
        console.log(`${c.yellow}Note: Team creation requires authentication${c.reset}`);
        console.log(`${c.dim}Team management requires backend service integration${c.reset}`);
        return false;
      }

      case "invite": {
        const email = args[0];
        const roleArg = args.find((a) => a.startsWith("--role="));
        const role = roleArg?.split("=")[1] || "developer";

        if (!email) {
          console.error(`${c.red}Error: email required${c.reset}`);
          return false;
        }

        // No backend exists — do NOT print "Invitation sent" for a no-op (that is a
        // literal false-green, the exact thing kit's thesis condemns). Fail honestly.
        console.error(
          `${c.red}Error: kit team invite is not implemented — no team backend is configured${c.reset}`,
        );
        console.error(
          `${c.dim}would invite ${email} as ${role}; team management requires backend service integration${c.reset}`,
        );
        return false;
      }

      case "members": {
        if (args[0] !== "list") {
          console.error(`${c.red}Unknown subcommand: ${args[0]}${c.reset}`);
          return false;
        }

        console.log(`${c.bold}Team Members${c.reset}\n`);
        console.log(`${c.dim}(Requires team context — run from project with .kit.toml)${c.reset}`);
        return false;
      }

      case "member": {
        if (args[0] !== "remove") {
          console.error(`${c.red}Unknown subcommand: ${args[0]}${c.reset}`);
          return false;
        }

        const email = args[1];
        if (!email) {
          console.error(`${c.red}Error: email required${c.reset}`);
          return false;
        }

        // No backend — never claim a removal that did not happen. Fail honestly.
        console.error(
          `${c.red}Error: kit team member remove is not implemented — no team backend is configured${c.reset}`,
        );
        console.error(
          `${c.dim}would remove ${email}; team management requires backend service integration${c.reset}`,
        );
        return false;
      }

      case "audit": {
        if (args[0] !== "log") {
          console.error(`${c.red}Unknown subcommand: ${args[0]}${c.reset}`);
          return false;
        }

        // flagInt, not a `--limit=`-only find: `kit team audit log --limit 3` printed
        // `(limit: 50)` — the flag parsed as nothing and the default won, silently. The old
        // form also had no NaN guard, so `--limit=abc` printed `(limit: NaN)`.
        const limit = flagInt(args, "--limit", 50);

        console.log(`${c.bold}Audit Log${c.reset}  ${c.dim}(limit: ${limit})${c.reset}\n`);
        console.log(`${c.dim}No audit events available${c.reset}`);
        return true;
      }

      default:
        console.error(`${c.red}Unknown subcommand: ${subcommand}${c.reset}`);
        console.error(`Run 'kit team --help' for usage information.`);
        return false;
    }
  } catch (err: unknown) {
    const error = err as Error;
    console.error(`${c.red}Error: ${error.message}${c.reset}`);
    return false;
  }
}
