/**
 * A downloaded package file handed to a package manager: `curl -O …/x.tgz && npm install -g ./x.tgz`,
 * `pip install ./x.whl`, `gem install ./x.gem`. The manager unpacks the file and runs what it ships
 * (npm lifecycle scripts, a source distribution's build, the entry points it puts on PATH). It is
 * the same chain as a fetched binary that is run, so the release gate asks for the same
 * `kit triage release` receipt.
 *
 * kit-research `100x-engineer-skill-vs-kit`: `npm install -g https://…/x.tgz` was refused (fail-closed,
 * no triage target), while a skill pack's documented install, the same tarball fetched with `curl`
 * and then installed from the local file in one command, passed all three harness payloads. Only
 * an operand that names a file (a path or a package-file extension) is read, so `npm install
 * left-pad` stays with the registry gate. Pure.
 */
import { headName } from "./install-gate-release-steps.js";
import { pathLike } from "./install-gate-release-uses.js";

/** The install subcommands of each manager, after its name (`uv pip install` is `uv` + `pip install`). */
const INSTALLS = new Map<string, string[][]>([
  ["npm", [["install"], ["i"], ["in"], ["add"]]],
  ["pnpm", [["add"], ["install"], ["i"]]],
  ["yarn", [["add"], ["global", "add"]]],
  ["bun", [["add"], ["install"], ["i"]]],
  ["pip", [["install"]]],
  ["pip3", [["install"]]],
  ["pipx", [["install"]]],
  ["uv", [["pip", "install"], ["tool", "install"], ["add"]]],
  ["gem", [["install"]]],
]);

/** Options whose value is a list or a place, never the package: `-r reqs.txt`, `--prefix dir`. */
const VALUE_FLAGS = new Set([
  "-r",
  "--requirement",
  "-c",
  "--constraint",
  "--prefix",
  "--target",
  "-t",
  "--root",
  "-C",
  "--cwd",
  "--dir",
  "--python",
  "--index-url",
  "-i",
  "--registry",
]);

/** A file a package manager installs from, rather than a registry name. */
const PACKAGE_FILE = /\.(?:tgz|tar|tar\.gz|tar\.bz2|tar\.xz|whl|zip|gem)$/i;

/** `python -m pip …` and `py -m pip …` as `pip …`. */
function managerArgv(argv: string[]): string[] {
  const head = headName(argv[0] ?? "");
  if (/^(?:python3?|py)$/.test(head) && argv[1] === "-m" && argv[2]) return argv.slice(2);
  return argv;
}

/** The words after the manager's install subcommand, or null when this is no install. */
function afterInstall(argv: string[]): string[] | null {
  const words = managerArgv(argv);
  const manager = headName(words[0] ?? "").replace(/\.(?:cmd|bat|ps1)$/, "");
  const rest = words.slice(1).filter((w) => !/^-/.test(w) || w === "--");
  for (const sub of INSTALLS.get(manager) ?? []) {
    if (sub.every((w, i) => rest[i] === w)) {
      const at = words.indexOf(sub[sub.length - 1]!, 1);
      return words.slice(at + 1);
    }
  }
  return null;
}

/** The files a package-manager install names: path-like operands or package-file names. */
export function installedPackageFiles(argv: string[]): string[] {
  const rest = afterInstall(argv);
  if (!rest) return [];
  const files: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i]!;
    if (VALUE_FLAGS.has(t)) i++;
    else if (!t.startsWith("-") && (pathLike(t) || PACKAGE_FILE.test(t))) files.push(t);
  }
  return files;
}
