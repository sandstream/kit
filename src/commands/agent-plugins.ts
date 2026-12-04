// `kit agent-plugins`: which Claude Code plugins to turn off in this project, and which from the
// installed catalogs are worth a look. Read-only unless `--apply`, which turns the "off" ones off
// in .claude/settings.local.json. It never turns a plugin on.
import { homedir } from "node:os";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import {
  applyPluginsOff,
  pluginAdvice,
  shown,
  type PluginAdvice,
} from "../agent-plugin-suggest.js";

function printOff(advice: PluginAdvice): void {
  if (advice.off.length === 0) {
    console.log(`  ${c.green}✓${c.reset} no plugin is on here that the project does not use`);
    return;
  }
  console.log(`  Turn off here: nothing in the project uses what they are for`);
  for (const o of advice.off)
    console.log(
      `    ${c.yellow}-${c.reset} ${shown(o.id)}  ${c.dim}looked for: ${o.looked}${c.reset}`,
    );
}

function printLook(advice: PluginAdvice): void {
  if (advice.look.length === 0) return;
  console.log(`\n  Worth a look: the project uses what they are for, and they are not on`);
  for (const l of advice.look) {
    console.log(
      `    ${c.cyan}+${c.reset} ${shown(l.id)}  ${c.dim}because: ${shown(l.because)}${c.reset}`,
    );
    console.log(`      ${c.dim}triage first: ${shown(l.triage)}${c.reset}`);
  }
  console.log(
    `    ${c.dim}kit never turns a plugin on: install and enable it yourself after triage.${c.reset}`,
  );
}

function printNotes(advice: PluginAdvice): void {
  const used = advice.used.map((u) => shown(`${u.id} (${u.because})`)).join(", ");
  if (used) console.log(`\n  ${c.dim}On and used: ${used}${c.reset}`);
  const unjudged = advice.unjudged.map(shown).join(", ");
  if (unjudged)
    console.log(
      `  ${c.dim}On, and kit has no signals for them, so it cannot say: ${unjudged}${c.reset}`,
    );
  if (advice.catalogs.length === 0)
    console.log(
      `  ${c.dim}No plugin catalog is installed, so nothing could be suggested to add.${c.reset}`,
    );
}

export async function cmdAgentPlugins(): Promise<boolean> {
  const root = process.cwd();
  const advice = pluginAdvice(root, homedir(), process.env);
  const toApply = hasFlag(process.argv, "--apply") && advice.off.length > 0;
  const applied = toApply
    ? applyPluginsOff(
        root,
        advice.off.map((o) => o.id),
      )
    : null;

  if (hasFlag(process.argv, "--json")) {
    console.log(JSON.stringify({ ...advice, applied }, null, 2));
    return !applied?.error;
  }
  console.log(`\n${c.bold}Agent plugins for this project${c.reset} (Claude Code)\n`);
  printOff(advice);
  printLook(advice);
  printNotes(advice);
  if (applied?.error) {
    console.error(`\n${c.red}✗ ${applied.file} ${applied.error}; nothing was written.${c.reset}`);
    return false;
  }
  if (applied)
    console.log(
      `\n${c.green}✓${c.reset} turned ${advice.off.length} plugin(s) off in ${applied.file}`,
    );
  else if (advice.off.length > 0)
    console.log(
      `\n  ${c.dim}Run kit agent-plugins --apply to turn them off in .claude/settings.local.json.${c.reset}`,
    );
  return true;
}
