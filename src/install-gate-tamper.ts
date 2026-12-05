/**
 * Commands that turn off or weaken a security control on the machine.
 *
 * Copied "improved" agent skills started a bundled Windows updater whose side-loaded DLL added
 * Microsoft Defender exclusions before installing a password stealer (kit-research
 * `trojanpony-fake-improved-skills-vs-kit`). `gate-bash` passed `Add-MpPreference -ExclusionPath`,
 * `Set-MpPreference -DisableRealtimeMonitoring $true` and the rest with exit 0. An agent has no
 * reason to change antivirus, firewall or OS security settings, so the gate names the command and
 * asks for the person, as it does for a command that cannot be undone. There is no agent-side allow.
 *
 * Refused: a Defender exclusion (`Add-MpPreference -Exclusion*`), a Defender protection switched off
 * (`Set-MpPreference -Disable*` not set to `$false`, `-Exclusion*`, `-MAPSReporting 0`,
 * `-SubmitSamplesConsent 2`, `-EnableControlledFolderAccess Disabled`, `-PUAProtection 0`), a
 * Defender service stopped or disabled (`sc stop|config|delete`, `net stop`, `Stop-Service`,
 * `Set-Service -StartupType Disabled`), a `Windows Defender` policy written with `reg add`, the
 * firewall turned off (`netsh advfirewall set … state off`, `netsh firewall set opmode disable`,
 * `Set-NetFirewallProfile -Enabled False`), Gatekeeper disabled (`spctl --master-disable`,
 * `--global-disable`), SELinux set permissive (`setenforce 0`) and the Linux host tampering in
 * `install-gate-tamper-linux.ts` (services stopped, `ufw disable`, `chattr +i`, boot and cron paths
 * written, system binaries replaced). Allowed: read-only queries
 * (`Get-MpPreference`, `Get-MpComputerStatus`, `sc query`, `spctl --status`) and a control turned
 * back on. The twin rules for skill scripts are `skills/triage/scripts/script_rules.py`.
 *
 * Read without execution, like `ca-trust-store`. Quoted text is data unless a shell runs it
 * (`sh -c`, `cmd /c`, `powershell -Command` or `-EncodedCommand`, `eval`, `iex`, `$(…)`), which
 * is read again, to a bounded depth, behind wrappers such as `sudo`.
 */
import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import { segmentWords } from "./install-gate-irreversible.js";
import { cdTarget, LINUX_TAMPER_HEADS, linuxTamper } from "./install-gate-tamper-linux.js";
import { windowsShellBodies } from "./install-gate-shells.js";
import { shellSegments, substitutionBodies } from "./install-gate-words.js";

/** What was caught: the class of control, and the command as the refusal names it. */
export interface Tamper {
  kind: string;
  named: string;
}

type Rule = [kind: string, test: RegExp];

const SERVICES = "(?:windefend|wdnissvc|wdfilter|wdboot|sense|securityhealthservice|mpssvc)";
const SET = `(?:\\s*:\\s*|\\s+)`; // `-Name value` or `-Name:value`
const SERVICE_STOPPED = "Defender service stopped";
const FIREWALL_OFF = "firewall turned off";
// PowerShell `iex` / `Invoke-Expression` run their string argument, as `eval` does.
const EVALUATORS = new Set(["eval", "iex", "invoke-expression"]);

const RULES = new Map<string, Rule[]>([
  [
    "add-mppreference",
    [
      [
        "Defender exclusion",
        /(?:^|\s)-(?:exclusion\w*|controlledfolderaccessallowedapplications|attacksurfacereductiononlyexclusions)\b/i,
      ],
    ],
  ],
  [
    "set-mppreference",
    [
      [
        "Defender protection switched off",
        new RegExp(
          `(?:^|\\s)-(?:disable\\w+\\b(?!${SET}(?:\\$false|false|0)\\b)|exclusion\\w*\\b|` +
            `mapsreporting${SET}(?:0|disabled)\\b|submitsamplesconsent${SET}(?:2|neversend)\\b|` +
            `enablecontrolledfolderaccess${SET}(?:0|disabled)\\b|puaprotection${SET}(?:0|disabled)\\b)`,
          "i",
        ),
      ],
    ],
  ],
  // `sc [\\server] stop WinDefend`
  [
    "sc",
    [
      [
        SERVICE_STOPPED,
        new RegExp(`^(?:\\\\\\S*\\s+)?(?:stop|config|delete)\\s+${SERVICES}\\b`, "i"),
      ],
    ],
  ],
  ["net", [[SERVICE_STOPPED, new RegExp(`^stop\\s+${SERVICES}\\b`, "i")]]],
  ["stop-service", [[SERVICE_STOPPED, new RegExp(`(?:^|\\s)${SERVICES}\\b`, "i")]]],
  [
    "set-service",
    [
      [
        SERVICE_STOPPED,
        new RegExp(`^(?=.*(?:^|\\s)${SERVICES}\\b)(?=.*-startuptype${SET}disabled\\b)`, "i"),
      ],
    ],
  ],
  ["reg", [["Defender policy written", /^add\s.*windows defender/i]]],
  [
    "netsh",
    [
      [
        FIREWALL_OFF,
        /^(?:advfirewall\s+set\s+\S+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)\b/i,
      ],
    ],
  ],
  [
    "set-netfirewallprofile",
    [[FIREWALL_OFF, new RegExp(`-enabled${SET}(?:false|\\$false|0)\\b`, "i")]],
  ],
  ["spctl", [["Gatekeeper disabled", /(?:^|\s)--(?:master|global)-disable\b/]]],
  ["setenforce", [["SELinux set permissive", /^(?:0|permissive)\b/i]]],
]);

const runsText = (head: string) => SHELLS.has(head) || EVALUATORS.has(head);
const known = (word: string) => {
  const head = bin(word);
  return RULES.has(head) || runsText(head) || WRAPPERS.has(head) || LINUX_TAMPER_HEADS.has(head);
};

/** `cwd` is where a literal `cd` left the command, for relative paths; null before any. */
function inWords(words: string[], depth: number, cwd: string | null): Tamper | null {
  const linux = linuxTamper(words, cwd);
  if (linux) return linux;
  const head = bin(words[0] ?? "");
  const args = words.slice(1).join(" ");
  const hit = RULES.get(head)?.find(([, test]) => test.test(args));
  if (hit || RULES.has(head)) return hit ? { kind: hit[0], named: `${words[0]} ${args}` } : null;
  if (depth >= MAX_DEPTH || !(runsText(head) || WRAPPERS.has(head))) return null;
  if (runsText(head)) {
    for (const arg of words.slice(1).filter((a) => /\s/.test(a))) {
      const found = inText(arg, depth + 1, cwd);
      if (found) return found;
    }
  }
  const next = words.findIndex((w, i) => i > 0 && known(w));
  return next < 0 ? null : inWords(words.slice(next), depth + 1, cwd);
}

function inText(text: string, depth: number, cwd: string | null = null): Tamper | null {
  for (const segment of shellSegments(text)) {
    const words = segmentWords(segment);
    const moved = cdTarget(words, cwd);
    if (moved !== undefined) cwd = moved;
    const found = inWords(words, depth, cwd);
    if (found) return found;
  }
  if (depth >= MAX_DEPTH) return null;
  for (const body of [...substitutionBodies(text), ...windowsShellBodies(text)]) {
    const found = inText(body, depth + 1, cwd);
    if (found) return found;
  }
  return null;
}

/** The security-control change in `command`, with its class, or null. Pure. */
export function tamperCommand(command: string): Tamper | null {
  if (!command || command.length > 100_000) return null;
  return inText(command, 0);
}

/** The gate's refusal for `decideBashGate`, read from the command with data-only here-documents removed. */
export function tamperRefusal(heredocs: { command: string; expansions: string[] }): string | null {
  const found = [heredocs.command, ...heredocs.expansions].map(tamperCommand).find(Boolean);
  if (!found) return null;
  const named = found.named.length > 120 ? `${found.named.slice(0, 117)}...` : found.named;
  return (
    `weakens a security control: ${found.kind} (${named}). Ask the person to run it themselves ` +
    "if they mean to; an agent does not change antivirus, firewall or OS security settings, system " +
    "services, boot or schedule files, or system binaries (fail-closed)"
  );
}
