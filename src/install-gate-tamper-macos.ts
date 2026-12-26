/**
 * macOS protections an agent turns off, beside Gatekeeper (`spctl`) in `install-gate-tamper.ts`.
 *
 * `gate-bash` knew one macOS command and let the rest pass (kit-research
 * `macos-for-parallel-agents-vs-kit`). Refused here, with the same refuse-and-ask-the-person reply:
 *
 *   - the firewall turned off: `socketfilterfw --setglobalstate off`, `pfctl -d`, and the same
 *     setting written with `defaults write …/com.apple.alf globalstate -int 0`;
 *   - disk encryption turned off (`fdesetup disable`);
 *   - system integrity protection turned off (`csrutil disable`);
 *   - the download quarantine turned off (`defaults write com.apple.LaunchServices LSQuarantine
 *     -bool false`), which is what makes Gatekeeper look at a download at all;
 *   - the malware scanner stopped (`launchctl unload|bootout|disable|remove|kill` on XProtect, MRT,
 *     the policy daemon or endpoint security);
 *   - security updates turned off (`softwareupdate --schedule off`, and the settings behind it).
 *
 * Allowed: reading any of them, and turning one back on. `xattr -d com.apple.quarantine` on one file
 * passes: it is how a person opens one app they trust. Pure.
 */
import { bin } from "./install-gate-hooks.js";

interface MacTamper {
  kind: string;
  named: string;
}

const FIREWALL_OFF = "firewall turned off";
const UPDATES_OFF = "security updates turned off";

const OFF = /^(?:false|no|off|0)$/i;
const STOP_VERBS = new Set(["unload", "bootout", "disable", "remove", "stop", "kill"]);
const SECURITY_SERVICE =
  /com\.apple\.(?:xprotect|mrt\b|alf\b|syspolicyd|security\.syspolicy|endpointsecurity|securityd\b|trustd\b)/i;

/** `defaults write <domain> <key> … <off value>` that switches a protection off, by domain and key. */
const SETTINGS: readonly [domain: RegExp, key: RegExp, kind: string][] = [
  [/com\.apple\.launchservices/i, /^lsquarantine$/i, "download quarantine turned off"],
  [/com\.apple\.alf/i, /^globalstate$/i, FIREWALL_OFF],
  [
    /com\.apple\.softwareupdate/i,
    /^(?:automaticcheckenabled|criticalupdateinstall|configdatainstall)$/i,
    UPDATES_OFF,
  ],
];

/** The heads this module reads, so a wrapper (`sudo`, `nohup`) is followed to them. */
export const MACOS_TAMPER_HEADS = new Set([
  "socketfilterfw",
  "pfctl",
  "fdesetup",
  "csrutil",
  "defaults",
  "launchctl",
  "softwareupdate",
]);

function settingOff(args: readonly string[]): string | null {
  const write = args.indexOf("write");
  if (write < 0) return null;
  const [domain = "", key = "", ...value] = args.slice(write + 1);
  if (!OFF.test(value.at(-1) ?? "")) return null;
  return SETTINGS.find(([d, k]) => d.test(domain) && k.test(key))?.[2] ?? null;
}

/** True when `option` is followed by, or joined to, an off value. */
function optionOff(args: readonly string[], option: string): boolean {
  const at = args.indexOf(option);
  return at >= 0 && OFF.test(args[at + 1] ?? "");
}

const KINDS: Record<string, (args: readonly string[]) => string | null> = {
  socketfilterfw: (args) => (optionOff(args, "--setglobalstate") ? FIREWALL_OFF : null),
  // `-d` alone or in a cluster (`-dq`); `-D name=value` defines a macro.
  pfctl: (args) => (args.some((a) => /^-[a-zA-Z]*d/.test(a)) ? FIREWALL_OFF : null),
  fdesetup: (args) => (args[0] === "disable" ? "disk encryption turned off" : null),
  csrutil: (args) => (args.includes("disable") ? "system integrity protection turned off" : null),
  defaults: settingOff,
  launchctl: (args) =>
    STOP_VERBS.has(args[0] ?? "") && args.some((a) => SECURITY_SERVICE.test(a))
      ? "malware protection stopped"
      : null,
  softwareupdate: (args) => (optionOff(args, "--schedule") ? UPDATES_OFF : null),
};

/** The macOS tampering in one command's words (wrappers already removed), or null. */
export function macosTamper(words: readonly string[]): MacTamper | null {
  const head = bin(words[0] ?? "");
  const kind = MACOS_TAMPER_HEADS.has(head) ? KINDS[head](words.slice(1)) : null;
  return kind ? { kind, named: words.join(" ") } : null;
}
