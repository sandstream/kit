/**
 * Remote-access and remote-management (RMM) agents an agent session installs.
 *
 * A remote-access tool seen in a public threat report (kit-research O7) installed a commercial
 * endpoint-management agent with one `msiexec` line; `gate-bash` passed it with exit 0, and
 * `winget`, `choco` and `apt` installs are outside the install gate. Such an agent gives someone
 * outside the session control of the machine, so installing one is a person's decision: the gate
 * refuses it and there is no agent-side allow.
 *
 * Refused: a package-manager install that names one of the products below (`winget`, `choco`,
 * `scoop`, `brew` (with or without `--cask`), `apt`/`apt-get`, `dnf`/`yum`, `snap`, `flatpak`),
 * and `msiexec` (directly or through `Start-Process`/`start`) of a package whose file name is one
 * of theirs. A name list goes stale, so this is a cheap floor, not an inventory: a product missing
 * here passes as before. Read without execution, through `sh -c`, `cmd /c`, `powershell -Command`,
 * substitutions and wrappers such as `sudo`.
 */
import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import { segmentWords } from "./install-gate-irreversible.js";
import { runOperand } from "./install-gate-release-uses.js";
import { windowsShellBodies } from "./install-gate-shells.js";
import { shellSegments, substitutionBodies } from "./install-gate-words.js";

/**
 * The products, and the names their vendors publish their installers under, matched against a
 * package id or an `.msi` file name, lower-case. Where each name comes from:
 *
 * - AnyDesk: `AnyDesk.msi` and custom-client MSIs (anydesk.com), winget `AnyDeskSoftwareGmbH.AnyDesk`,
 *   choco `anydesk` / `anydesk.install`, brew cask `anydesk`.
 * - TeamViewer: `TeamViewer_Host.msi`, `TeamViewer_Full.msi` (teamviewer.com MSI deployment),
 *   winget `TeamViewer.TeamViewer[.Host]`, choco `teamviewer`, brew cask `teamviewer`, the `.deb`/`.rpm` `teamviewer`.
 * - ScreenConnect / ConnectWise Control: `ScreenConnect.ClientSetup.msi`,
 *   `ConnectWiseControl.ClientSetup.msi` (the access-agent installer a ScreenConnect server hands out).
 * - RustDesk: `rustdesk-<ver>-x86_64.msi` (github.com/rustdesk releases), winget `RustDesk.RustDesk`,
 *   flatpak `com.rustdesk.RustDesk`, brew cask `rustdesk`.
 * - Splashtop: `Splashtop_Streamer_Windows_*.msi` (splashtop.com deployment), winget
 *   `Splashtop.SplashtopStreamer`, brew cask `splashtop-streamer`.
 * - ManageEngine Endpoint Central (Desktop Central) / UEMS agent: `UEMSAgent.msi`,
 *   `DesktopCentralAgent.msi` (manageengine.com agent installation guide).
 * - Atera: `AteraAgent.msi`, `setup_*.msi` from the Atera console (atera.com), whose service is `AteraAgent`.
 * - NinjaOne (NinjaRMM): `NinjaOneAgent-*.msi`, formerly `NinjaRMMAgent` (ninjaone.com).
 * - Kaseya VSA: the `KcsSetup` agent installer and `Kaseya*` packages (kaseya.com).
 * - Action1: `action1_agent(*).msi` (action1.com).
 * - MeshCentral: `meshagent` / MeshCentral agent installers (meshcentral.com, github.com/Ylianst/MeshCentral).
 * - TacticalRMM: `tacticalagent-v*.exe` / MSI (github.com/amidaware/tacticalrmm).
 * - SimpleHelp: `SimpleHelp*` remote-access installers (simple-help.com).
 * - Chrome Remote Desktop: `chromeremotedesktophost.msi` (remotedesktop.google.com), winget
 *   `Google.ChromeRemoteDesktopHost`, choco `chrome-remote-desktop-host`, the `.deb` `chrome-remote-desktop`.
 */
export const REMOTE_ACCESS_PRODUCTS: ReadonlyArray<readonly [product: string, name: RegExp]> = [
  ["AnyDesk", /anydesk/],
  ["TeamViewer", /teamviewer/],
  ["ScreenConnect (ConnectWise Control)", /screenconnect|connectwise[-_. ]?control/],
  ["RustDesk", /rustdesk/],
  ["Splashtop", /splashtop/],
  ["ManageEngine Endpoint Central agent", /uemsagent|desktopcentralagent|endpoint[-_. ]?central/],
  ["Atera", /(?:^|[^a-z])atera(?:agent)?(?![a-z])|ateraagent/],
  ["NinjaOne", /ninjaone|ninjarmm/],
  ["Kaseya", /kaseya|kcssetup/],
  ["Action1", /action1/],
  ["MeshCentral", /meshcentral|meshagent/],
  ["TacticalRMM", /tacticalrmm|tacticalagent/],
  ["SimpleHelp", /simplehelp|simple-help/],
  ["Chrome Remote Desktop", /chrome[-_. ]?remote[-_. ]?desktop/],
];

/** Package managers and the verbs that install with them. */
const INSTALLERS: Record<string, ReadonlySet<string>> = {
  winget: new Set(["install", "add"]),
  choco: new Set(["install", "upgrade"]),
  scoop: new Set(["install"]),
  brew: new Set(["install", "reinstall"]),
  apt: new Set(["install", "reinstall"]),
  "apt-get": new Set(["install", "reinstall"]),
  aptitude: new Set(["install"]),
  dnf: new Set(["install", "reinstall"]),
  yum: new Set(["install", "reinstall"]),
  microdnf: new Set(["install"]),
  snap: new Set(["install"]),
  flatpak: new Set(["install"]),
};

/** The product a package id or file name belongs to, or null. */
export function remoteAccessProduct(name: string): string | null {
  const n = (name.split(/[\\/]/).pop() ?? "").toLowerCase();
  return REMOTE_ACCESS_PRODUCTS.find(([, re]) => re.test(n))?.[0] ?? null;
}

interface Found {
  product: string;
  named: string;
}

function inWords(words: string[]): Found | null {
  const head = bin(words[0] ?? "");
  const named = words.join(" ");
  const verbs = Object.hasOwn(INSTALLERS, head) ? INSTALLERS[head] : undefined;
  if (verbs) {
    const verb = words.slice(1).find((w) => !w.startsWith("-"));
    const installs = verb !== undefined && verbs.has(verb.toLowerCase());
    const product = installs
      ? words
          .slice(1)
          .filter((w) => !w.startsWith("-") && w !== verb)
          .map(remoteAccessProduct)
          .find(Boolean)
      : null;
    return product ? { product, named } : null;
  }
  const uninstall = words.some((w) =>
    w.split(/[\s,]+/).some((a) => /^[/-](?:x|uninstall)$/i.test(a)),
  );
  const pkg = uninstall ? null : runOperand(words);
  const product = pkg && /\.msi$/i.test(pkg) ? remoteAccessProduct(pkg) : null;
  return product ? { product, named } : null;
}

const known = (w: string): boolean => {
  const h = bin(w);
  return Object.hasOwn(INSTALLERS, h) || h === "msiexec" || SHELLS.has(h) || WRAPPERS.has(h);
};

function inSegment(words: string[], depth: number): Found | null {
  const found = inWords(words);
  if (found || depth >= MAX_DEPTH) return found;
  const head = bin(words[0] ?? "");
  if (SHELLS.has(head)) {
    for (const arg of words.slice(1).filter((a) => /\s/.test(a))) {
      const inner = inText(arg, depth + 1);
      if (inner) return inner;
    }
  }
  if (!WRAPPERS.has(head) && !SHELLS.has(head)) return null;
  const next = words.findIndex((w, i) => i > 0 && known(w));
  return next < 0 ? null : inSegment(words.slice(next), depth + 1);
}

function inText(text: string, depth: number): Found | null {
  for (const segment of shellSegments(text)) {
    const found = inSegment(segmentWords(segment), depth);
    if (found) return found;
  }
  if (depth >= MAX_DEPTH) return null;
  for (const body of [...substitutionBodies(text), ...windowsShellBodies(text)]) {
    const found = inText(body, depth + 1);
    if (found) return found;
  }
  return null;
}

/** The remote-access agent `command` installs, with the command that installs it, or null. Pure. */
export function remoteAccessInstall(command: string): Found | null {
  if (!command || command.length > 100_000) return null;
  return inText(command, 0);
}

/** The gate's refusal for `decideBashGate`, read from the command with data-only here-documents removed. */
export function remoteAccessRefusal(heredocs: {
  command: string;
  expansions: string[];
}): string | null {
  const found = [heredocs.command, ...heredocs.expansions].map(remoteAccessInstall).find(Boolean);
  if (!found) return null;
  const named = found.named.length > 120 ? `${found.named.slice(0, 117)}...` : found.named;
  return (
    `remote-access agent installed: ${found.product} (${named}). It gives someone remote control ` +
    "of this machine, so a person decides whether to install it; an agent does not (fail-closed)"
  );
}
