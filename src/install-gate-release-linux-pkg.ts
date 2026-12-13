/**
 * A Linux package file handed to the system package manager: `dpkg -i x.deb`, `apt install ./x.deb`,
 * `rpm -ivh x.rpm`, `dnf install ./x.rpm`, `zypper in x.rpm`. The manager runs the package's
 * maintainer scripts (`preinst`, `postinst`, `%post`) as root, so a package fetched in the same
 * command is the same chain as a fetched binary that is run, and the release gate asks for the
 * same `kit triage release` receipt. `dnf install https://…/x.rpm` (and rpm, yum, zypper) fetches
 * the package itself: a fetch and an install in one word, as `msiexec /i https://…` is.
 *
 * kit-research `turnstone-vs-kit`: a desktop agent app ships for Linux as a `.deb` from its own
 * download server. `curl -fsSLO …/x.exe && ./x.exe` and `msiexec /i …`, and a macOS `.pkg`, were
 * refused, while `curl -fsSLO …/x.deb && sudo dpkg -i x.deb` and `apt-get install -y /tmp/x.deb`
 * passed in both the Claude Code and the Codex payload. A registry name (`apt install ripgrep`)
 * stays out of this rule: only an operand that names a file (a path, or a `.deb`/`.rpm` name) or
 * a URL is read. Pure.
 */
import { headName } from "./install-gate-release-steps.js";
import { pathLike } from "./install-gate-release-uses.js";

/** Managers that install with a subcommand, and the subcommands that install. */
const SUBCOMMAND_MANAGERS = new Map<string, Set<string>>([
  ["apt", new Set(["install", "reinstall"])],
  ["apt-get", new Set(["install", "reinstall"])],
  ["aptitude", new Set(["install", "reinstall"])],
  ["nala", new Set(["install"])],
  ["dnf", new Set(["install", "localinstall", "reinstall", "upgrade"])],
  ["dnf5", new Set(["install", "reinstall", "upgrade"])],
  ["yum", new Set(["install", "localinstall", "reinstall", "upgrade"])],
  ["microdnf", new Set(["install", "reinstall", "upgrade"])],
  ["zypper", new Set(["install", "in"])],
]);

/** dpkg installs with an action option, not a subcommand. */
const DPKG_ACTIONS = new Set(["-i", "--install", "--unpack"]);
/** rpm installs with `-i`, `-U` or `-F`, alone or with letters after it (`-ivh`); `-qi` is a query. */
const RPM_SHORT = /^-[iUF][A-Za-z]*$/;
const RPM_LONG = new Set(["--install", "--upgrade", "--freshen", "--reinstall"]);

/** Options whose value is a place or a setting, never the package. */
const VALUE_FLAGS = new Set([
  "-o",
  "-c",
  "-t",
  "--config",
  "--target-release",
  "--root",
  "--admindir",
  "--instdir",
  "--dbpath",
  "--prefix",
  "--relocate",
  "--installroot",
  "--releasever",
  "--repo",
  "--repofrompath",
  "--setopt",
]);

const PACKAGE_FILE = /\.(?:deb|rpm)$/i;
const URL_ = /^https?:\/\//i;

export interface SystemPackageOperands {
  /** Local package files the manager installs. */
  files: string[];
  /** Package URLs the manager downloads and installs itself. */
  urls: string[];
}

const NONE: SystemPackageOperands = { files: [], urls: [] };

/** The operands after the install action, or null when this is no install by a system manager. */
function installOperands(argv: string[]): string[] | null {
  const head = headName(argv[0] ?? "");
  const words = argv.slice(1);
  if (head === "dpkg") return words.some((w) => DPKG_ACTIONS.has(w)) ? words : null;
  if (head === "rpm") return words.some((w) => RPM_SHORT.test(w) || RPM_LONG.has(w)) ? words : null;
  if (head === "gdebi" || head === "gdebi-gtk") return words;
  const subs = SUBCOMMAND_MANAGERS.get(head);
  if (!subs) return null;
  const at = subcommandAt(words);
  return at !== -1 && subs.has(words[at]!) ? words.slice(at + 1) : null;
}

/** The first word that is neither an option nor an option's value (`apt -o K=V install`). */
function subcommandAt(words: string[]): number {
  for (let i = 0; i < words.length; i++) {
    if (VALUE_FLAGS.has(words[i]!)) i++;
    else if (!words[i]!.startsWith("-")) return i;
  }
  return -1;
}

/** The package files and URLs a system package manager is told to install. */
export function systemPackageOperands(argv: string[]): SystemPackageOperands {
  const words = installOperands(argv);
  if (!words) return NONE;
  const out: SystemPackageOperands = { files: [], urls: [] };
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    if (VALUE_FLAGS.has(w)) i++;
    else if (w.startsWith("-")) continue;
    else if (URL_.test(w)) out.urls.push(w);
    else if (pathLike(w) || PACKAGE_FILE.test(w)) out.files.push(w);
  }
  return out;
}
