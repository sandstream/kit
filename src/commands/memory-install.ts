// `kit memory install` / `uninstall`: wire and remove kit's Claude Code and Codex lifecycle hooks,
// the status line and, with `--turn-end-needs`, the opt-in Stop hook. Split from memory.ts.
import { join } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import { ensureKitWrapper } from "../kit-wrapper.js";
import {
  installMemoryHooks,
  installCodexMemoryHooks,
  uninstallMemoryHooks,
  uninstallCodexMemoryHooks,
  installStatusline,
  uninstallStatusline,
  installTurnEndHooks,
  uninstallTurnEndHooks,
  getClaudeSettingsPath,
  getCodexHooksPath,
} from "../memory/install.js";

function printHookInstall(
  harness: string,
  r: { added: string[]; updated: string[]; alreadyPresent: string[] },
): void {
  for (const e of r.added) console.log(`${c.green}✓${c.reset} installed ${harness} ${e} hook`);
  for (const e of r.updated)
    console.log(`${c.green}✓${c.reset} updated ${harness} ${e} hook command`);
  for (const e of r.alreadyPresent)
    console.log(`${c.dim}• ${harness} ${e} hook already present${c.reset}`);
}

export async function memInstall(): Promise<boolean> {
  // Create the self-healing wrapper FIRST so installMemoryHooks embeds its path.
  // The wrapper restores the tool PATH a non-login hook shell drops, then exec's
  // the real kit — so memory capture fires even in containers/CI/agent runners.
  const w = ensureKitWrapper();
  if (w.action === "written" || w.action === "updated") {
    console.log(
      `${c.green}✓${c.reset} ${w.action} self-healing wrapper ${c.dim}${w.path}${c.reset}`,
    );
  } else if (w.action === "unmanaged") {
    console.log(`${c.yellow}!${c.reset} ${w.detail}`);
  } else if (w.action === "skipped") {
    console.log(`${c.yellow}!${c.reset} ${w.detail}`);
  }
  const claude = installMemoryHooks();
  const codex = installCodexMemoryHooks();
  printHookInstall("Claude Code", claude);
  printHookInstall("Codex", codex);

  // Also wire the status line (the setup score + open-PAL ⚠ count, visible in the
  // terminal) — unless --no-statusline, and never clobbering a custom statusLine.
  if (!hasFlag(process.argv, "--no-statusline")) {
    const sl = installStatusline();
    if (sl.status === "added")
      console.log(`${c.green}✓${c.reset} wired status line ${c.dim}(kit statusline)${c.reset}`);
    else if (sl.status === "updated")
      console.log(`${c.green}✓${c.reset} updated status line command`);
    else if (sl.status === "already") console.log(`${c.dim}• status line already wired${c.reset}`);
    else
      console.log(
        `${c.yellow}!${c.reset} you already have a custom statusLine — left as-is. ` +
          `To show kit's score + PAL count, set its command to \`kit statusline\` (or run with --no-statusline to silence this).`,
      );
  }

  const turnEnd = installTurnEndIfAsked();
  console.log(`${c.dim}Claude settings: ${getClaudeSettingsPath()}${c.reset}`);
  console.log(`${c.dim}Codex hooks: ${getCodexHooksPath()}${c.reset}`);
  if (codex.added.length > 0 || turnEnd) {
    console.log(
      `${c.yellow}!${c.reset} Restart/refresh Codex, open ${c.bold}/hooks${c.reset}, and trust the new hooks; Codex skips unreviewed command hooks.`,
    );
  }
  if (!claude.resolved || !codex.resolved) {
    console.log(
      `${c.yellow}!${c.reset} Could not resolve kit's hook wrapper — hooks use a bare \`kit\`, ` +
        `which only fires if kit is on the hook shell's PATH (often not the case). ` +
        `Reinstall kit globally and re-run, or edit the commands in ${getClaudeSettingsPath()} to "$HOME/.kit/bin/kit".`,
    );
  }
  return true;
}

/**
 * `--turn-end-needs`: the opt-in Stop hook (src/memory/turn-end-needs.ts). Without the flag
 * nothing is written. Returns whether a Codex hook was added, which Codex must be told to trust.
 */
function installTurnEndIfAsked(): boolean {
  if (!hasFlag(process.argv, "--turn-end-needs")) return false;
  const { claude, codex } = installTurnEndHooks();
  const rows: Array<[string, { added: string[]; updated: string[] }]> = [
    ["Claude Code", claude],
    ["Codex", codex],
  ];
  for (const [name, r] of rows) {
    if (r.added.length)
      console.log(`${c.green}✓${c.reset} installed ${name} Stop hook (turn-end needs line)`);
    else if (r.updated.length)
      console.log(`${c.green}✓${c.reset} updated ${name} Stop hook command`);
    else console.log(`${c.dim}• ${name} Stop hook (turn-end needs line) already present${c.reset}`);
  }
  return codex.added.length > 0;
}

export async function memUninstall(): Promise<boolean> {
  const claude = uninstallMemoryHooks();
  const codex = uninstallCodexMemoryHooks();
  const turnEnd = uninstallTurnEndHooks();
  for (const [name, removed] of [
    ["Claude Code", turnEnd.claude],
    ["Codex", turnEnd.codex],
  ] as const) {
    if (removed.length)
      console.log(`${c.green}✓${c.reset} removed ${name} Stop hook (turn-end needs line)`);
  }
  if (claude.removed.length || codex.removed.length) {
    for (const e of claude.removed)
      console.log(`${c.green}✓${c.reset} removed Claude Code ${e} hook`);
    for (const e of codex.removed) console.log(`${c.green}✓${c.reset} removed Codex ${e} hook`);
  } else {
    console.log(`${c.dim}no kit memory hooks were installed${c.reset}`);
  }
  const slRemoved = uninstallStatusline().removed;
  if (slRemoved) {
    console.log(`${c.green}✓${c.reset} removed kit status line`);
  }
  // Removing the hooks tears down the self-playing capture loop — a security-relevant
  // event. Audit it (best-effort, fail-open) so a teardown isn't invisible when audit
  // is enabled. A no-op when audit is off (the default), so no surprise files appear.
  if (claude.removed.length || codex.removed.length || slRemoved) {
    try {
      const { logAuditEvent } = await import("../audit.js");
      const { mergeGovernanceConfigAsync } = await import("../governance.js");
      const { loadConfig } = await import("../config.js");
      const cfg = await loadConfig(join(process.cwd(), ".kit.toml")).catch(
        () => ({}) as Awaited<ReturnType<typeof loadConfig>>,
      );
      const gov = await mergeGovernanceConfigAsync(cfg.governance);
      await logAuditEvent(gov, {
        operation: "memory.hooks.uninstall",
        environment: gov.environment,
        success: true,
        metadata: {
          removedHooks: { claude: claude.removed, codex: codex.removed },
          statusline: slRemoved,
        },
      });
    } catch {
      // audit is best-effort here — never let it block or fail an uninstall
    }
  }
  return true;
}
