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
 * written, system binaries replaced), the macOS protections in `install-gate-tamper-macos.ts` and kit's cooling period turned off through the environment
 * and kit's other switches (`install-gate-cooling-env.ts`). Allowed: read-only queries
 * (`Get-MpPreference`, `Get-MpComputerStatus`, `sc query`, `spctl --status`) and a control turned
 * back on. The twin rules for skill scripts are `skills/triage/scripts/script_rules.py`.
 *
 * Read without execution, like `ca-trust-store`. Quoted text is data unless a shell runs it
 * (`sh -c`, `cmd /c`, `powershell -Command` or `-EncodedCommand`, `eval`, `iex`, `$(…)`), which
 * is read again, to a bounded depth, behind wrappers such as `sudo`.
 */
import { coolingSwitchRefusal } from "./install-gate-cooling-env.js";
import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import { segmentWords } from "./install-gate-irreversible.js";
import { cdTarget, LINUX_TAMPER_HEADS, linuxTamper } from "./install-gate-tamper-linux.js";
import { MACOS_TAMPER_HEADS, macosTamper } from "./install-gate-tamper-macos.js";
import { nestedBodies } from "./install-gate-shells.js";
import { shellSegments } from "./install-gate-words.js";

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

/**
 * What one class of command looks for in a single command's words (wrappers already removed),
 * and the command heads it reads, so a wrapper (`sudo`, `nohup`) is followed to them.
 */
export interface WordsReader {
  find: (words: string[], cwd: string | null) => Tamper | null;
  heads: ReadonlySet<string>;
}

const CONTROLS: WordsReader = {
  find(words, cwd) {
    const host = linuxTamper(words, cwd) ?? macosTamper(words);
    if (host) return host;
    const args = words.slice(1).join(" ");
    const hit = RULES.get(bin(words[0] ?? ""))?.find(([, test]) => test.test(args));
    return hit ? { kind: hit[0], named: `${words[0]} ${args}` } : null;
  },
  heads: new Set([...RULES.keys(), ...LINUX_TAMPER_HEADS, ...MACOS_TAMPER_HEADS]),
};

/** `cwd` is where a literal `cd` left the command, for relative paths; null before any. */
function inWords(
  words: string[],
  depth: number,
  cwd: string | null,
  reader: WordsReader,
): Tamper | null {
  const found = reader.find(words, cwd);
  if (found) return found;
  const head = bin(words[0] ?? "");
  if (depth >= MAX_DEPTH || !(runsText(head) || WRAPPERS.has(head))) return null;
  if (runsText(head)) {
    for (const arg of words.slice(1).filter((a) => /\s/.test(a))) {
      const inner = inText(arg, depth + 1, cwd, reader);
      if (inner) return inner;
    }
  }
  const known = (w: string) => {
    const h = bin(w);
    return reader.heads.has(h) || runsText(h) || WRAPPERS.has(h);
  };
  const next = words.findIndex((w, i) => i > 0 && known(w));
  return next < 0 ? null : inWords(words.slice(next), depth + 1, cwd, reader);
}

function inText(
  text: string,
  depth: number,
  cwd: string | null,
  reader: WordsReader,
  closed = false,
): Tamper | null {
  for (const segment of shellSegments(text)) {
    const words = segmentWords(segment);
    const moved = cdTarget(words, cwd);
    if (moved !== undefined) cwd = moved;
    const found = inWords(words, depth, cwd, reader);
    if (found) return found;
  }
  if (closed) return null;
  for (const body of nestedBodies(text)) {
    const found = inText(body, depth + 1, cwd, reader, true);
    if (found) return found;
  }
  return null;
}

/**
 * The first command `reader` finds in `command`, read through the same carriers as tampering:
 * shells that run their text, `eval`/`iex`, substitutions and wrappers. `cwd` is where the command
 * starts, when the reader needs relative paths. Pure.
 */
export function readCommand(
  command: string,
  reader: WordsReader,
  cwd: string | null = null,
): Tamper | null {
  if (!command || command.length > 100_000) return null;
  return inText(command, 0, cwd, reader);
}

/** The security-control change in `command`, with its class, or null. Pure. */
export function tamperCommand(command: string): Tamper | null {
  return readCommand(command, CONTROLS);
}

/**
 * The gate's refusal for `decideBashGate`, read from the command with data-only here-documents
 * removed. kit's own switches (the cooling period, elevation, prompts) set through the environment
 * are such controls.
 */
export function tamperRefusal(heredocs: { command: string; expansions: string[] }): string | null {
  const cooling = coolingSwitchRefusal(heredocs);
  if (cooling) return cooling;
  const found = [heredocs.command, ...heredocs.expansions].map(tamperCommand).find(Boolean);
  if (!found) return null;
  const named = found.named.length > 120 ? `${found.named.slice(0, 117)}...` : found.named;
  return (
    `weakens a security control: ${found.kind} (${named}). Ask the person to run it themselves ` +
    "if they mean to; an agent does not change antivirus, firewall or OS security settings, system " +
    "services, boot or schedule files, or system binaries (fail-closed)"
  );
}
