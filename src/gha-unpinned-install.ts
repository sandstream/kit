/**
 * A package a `run:` step installs or runs by name with no exact version (GitHub Actions).
 *
 * `npm install --no-save ajv ajv-formats` in a workflow has no version and no lockfile, so every
 * run resolves whatever the registry serves as newest at that moment: no cooling period, and a
 * hijacked release runs in the job on its first CI run (the Shai-Hulud worm class). Measured on
 * `cursor/plugins` at aa9d1df, `.github/workflows/validate-plugins.yml:26`: gha-audit reported its
 * two unpinned actions and nothing about this line. kit's own workflows pin every ad-hoc install.
 *
 * Flagged, in a block-style step's `run:` (one line, a `|` block, `&&`/`;`/`|` chains and `\`
 * continuations, flags anywhere between the command and the names):
 *   - npm: `npm install|i|in|add <name>` (`-g` too), `npm exec`, `npx <name>`, `npx -p <name>`;
 *   - pnpm `add`/`dlx`, yarn `add`/`global add`/`dlx`, bun `add`/`install <name>`, `bunx`, `bun x`;
 *   - pip, pip3, `python -m pip`, `uv pip install`; `pipx install|run`; `uvx`, `uv tool install|run`.
 * Pinned: an exact version (`name@1.2.3`, `name==1.2.3`, `uvx name@1.2.3`), or a git source at a
 * full 40-hex commit. `@latest`, `@next`, any dist-tag, a range (`^`, `~`, `>=`, `*`) and a partial
 * version are not. Not read as a package: `npm ci` and a bare install (the lockfile decides),
 * `pip install -r <file>`, `.`/`-e .`, local paths, tarballs and wheels, an `http(s)` archive URL,
 * and `uses:` lines (the unpinned-action rule in src/gha-audit.ts covers those).
 *
 * Severity is medium, the same as an unpinned action: both hand the choice of code that runs in
 * the job to whoever publishes next, with the job's token and secrets in reach. A name that comes
 * from a variable (`npm i -g "$TOOL"`, `${{ inputs.pkg }}`) is reported low, as unverifiable,
 * never as pinned.
 *
 * What the line scan cannot see, and therefore does not report: the value of a variable; installs
 * inside a script the step calls (`./ci/setup.sh`, a Makefile, a package.json script), inside a
 * composite or reusable action, or in a flow-style step (`- { run: … }`); a heredoc that is not run
 * as written; PowerShell backtick continuations. GitHub Actions only: GitLab CI and Bitbucket
 * Pipelines files are not read by this rule. Deterministic, no YAML dependency, no network.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { parseSteps, runCommands } from "./gha-agent-steps.js";
import { at } from "./gha-lines.js";

const UNPINNED_RULE = {
  id: "CWE-1357",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/1357.html",
  title: "Reliance on Insufficiently Trustworthy Component",
};

type Ecosystem = "npm" | "pypi";
/** `all`: every positional is a package. `first`: only the first is; the rest are its arguments. */
type Mode = "all" | "first";
interface Shape {
  eco: Ecosystem;
  mode: Mode;
  values: Set<string>; // flags that take the next word as their value
  packages: Set<string>; // flags whose value is a package spec
}
interface Install {
  manager: string;
  eco: Ecosystem;
  specs: string[];
}

const set = (...w: string[]): Set<string> => new Set(w);
const NPM_VALUES = set("--prefix", "--registry", "-w", "--workspace", "--omit", "--include");
const JS_VALUES = set("--registry", "-C", "--dir", "--filter", "-F", "--cwd", "--cache-dir");
const RUNNER_PACKAGES = set("-p", "--package");
const PIP_VALUES = set(
  ...["-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url"],
  ...["-f", "--find-links", "-t", "--target", "--prefix", "--root", "--trusted-host", "--python"],
  ...["--platform", "--python-version", "--only-binary", "--no-binary", "--cache-dir", "--src"],
);
const UV_VALUES = set("-p", "--python", "--index", "--index-url", "--extra-index-url", "-c");
const shape = (eco: Ecosystem, mode: Mode, values: Set<string>, packages = set()): Shape => ({
  eco,
  mode,
  values,
  packages,
});
const NPM_ADD = shape("npm", "all", NPM_VALUES);
const NPM_RUN = shape("npm", "first", set(...NPM_VALUES, "-c", "--call"), RUNNER_PACKAGES);
const JS_ADD = shape("npm", "all", JS_VALUES);
const JS_RUN = shape("npm", "first", JS_VALUES, RUNNER_PACKAGES);
const PIP_ADD = shape("pypi", "all", PIP_VALUES, set("-e", "--editable"));
const PIPX_ADD = shape("pypi", "all", set("--python", "--pip-args", "--index-url", "--suffix"));
const PIPX_RUN = shape("pypi", "first", PIPX_ADD.values, set("--spec"));
const UV_RUN = shape("pypi", "first", UV_VALUES, set("--from", "--with", "--with-editable"));

/** Subcommand → shape, per command. A nested key (`yarn global add`) is joined with a space. */
const COMMANDS: Record<string, Record<string, Shape>> = {
  npm: { install: NPM_ADD, i: NPM_ADD, in: NPM_ADD, add: NPM_ADD, exec: NPM_RUN, x: NPM_RUN },
  npx: { "": NPM_RUN },
  pnpm: { add: JS_ADD, install: JS_ADD, i: JS_ADD, dlx: JS_RUN },
  yarn: { add: JS_ADD, "global add": JS_ADD, dlx: JS_RUN },
  bun: { add: JS_ADD, install: JS_ADD, i: JS_ADD, x: JS_RUN },
  bunx: { "": JS_RUN },
  pip: { install: PIP_ADD },
  pipx: { install: PIPX_ADD, run: PIPX_RUN },
  uvx: { "": UV_RUN },
  uv: { "tool install": UV_RUN, "tool run": UV_RUN, "pip install": PIP_ADD },
};

/** Words that may come before the command: `sudo -E env CI=1 npm …`, `then npm …`. */
const PREFIXES = set(
  "sudo",
  "env",
  "time",
  "exec",
  "nohup",
  "command",
  "then",
  "do",
  "else",
  "!",
  "{",
);

const stripComment = (line: string): string => line.replace(/(^|\s)#.*$/, "");

/** The simple commands of one shell line, each as its words with quotes removed. */
function simpleCommands(line: string): string[][] {
  const compact = stripComment(line).replace(
    /\$\{\{([^}]*)\}\}/g,
    (_, x: string) => `\${{${x.replace(/[\s|&;()]/g, "")}}}`,
  );
  return compact.split(/&&|\|\||[;|()`]/).map((segment) => {
    const words = [...segment.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map(
      (m) => m[1] ?? m[2] ?? m[3],
    );
    return withoutRedirects(words);
  });
}

/** Drops `>file`, `2>&1` and `> file`. */
function withoutRedirects(words: string[]): string[] {
  const out: string[] = [];
  for (let n = 0; n < words.length; n++) {
    if (/^\d*[<>]+&?$/.test(words[n])) n++;
    else if (!/^\d*[<>]/.test(words[n])) out.push(words[n]);
  }
  return out;
}

/** The command's own words: leading prefixes, their flags and `VAR=value` assignments removed. */
function commandWords(words: string[]): string[] {
  let n = 0;
  while (
    n < words.length &&
    (PREFIXES.has(words[n]) ||
      /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[n]) ||
      (n > 0 && PREFIXES.has(words[n - 1]) && words[n].startsWith("-")))
  )
    n++;
  return words.slice(n);
}

/** `npm`, `pip`, … for a command word (a path, `pip3.12`, `python3 -m pip`), else null. */
function commandName(words: string[]): [string, string[]] | null {
  const base = (words[0] ?? "").split(/[\\/]/).pop() ?? "";
  if (/^pip\d*(\.\d+)?$/.test(base)) return ["pip", words.slice(1)];
  if (/^(python\d*(\.\d+)?|py)$/.test(base) && words[1] === "-m" && /^pip\d*$/.test(words[2]))
    return ["pip", words.slice(3)];
  return base in COMMANDS ? [base, words.slice(1)] : null;
}

/** The value of a `--flag=value` word, or of the next word; and the index to resume after. */
function flagValue(args: string[], n: number): [string | undefined, number] {
  const eq = args[n].indexOf("=");
  return eq > 0 ? [args[n].slice(eq + 1), n] : [args[n + 1], n + 1];
}

/** The package specs a command's arguments name, read with its shape. */
function specsOf(args: string[], s: Shape): string[] {
  const viaFlag: string[] = [];
  const positional: string[] = [];
  for (let n = 0; n < args.length; n++) {
    const word = args[n];
    if (word === "--") {
      positional.push(...args.slice(n + 1));
      break;
    }
    if (word.startsWith("-")) {
      const flag = word.split("=")[0];
      if (!s.packages.has(flag) && !(s.values.has(flag) && !word.includes("="))) continue;
      const [value, next] = flagValue(args, n);
      if (s.packages.has(flag) && value !== undefined) viaFlag.push(value);
      n = next;
      continue;
    }
    positional.push(word);
  }
  if (s.mode === "all") return [...viaFlag, ...positional];
  return viaFlag.length > 0 ? viaFlag : positional.slice(0, 1);
}

/** The install a simple command performs, or null when it installs nothing by name. */
function installOf(words: string[]): Install | null {
  const named = commandName(commandWords(words));
  if (!named) return null;
  const [cmd, args] = named;
  const table = COMMANDS[cmd];
  const found = args.findIndex((a) => !a.startsWith("-"));
  const first = found < 0 ? args.length : found;
  for (const depth of [2, 1, 0]) {
    const sub = args.slice(first, first + depth).join(" ");
    const s = table[sub];
    if (!s || args.slice(first, first + depth).length < depth) continue;
    const rest = [...args.slice(0, first), ...args.slice(first + depth)];
    return { manager: [cmd, sub].join(" ").trim(), eco: s.eco, specs: specsOf(rest, s) };
  }
  return null;
}

const FULL_COMMIT = /[#@][0-9a-f]{40}$/i;
const EXACT_SEMVER = /^v?=?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const EXACT_PEP440 = /^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?(===?|@)v?\d[^\s=<>!~,;*@]*$/;

const isLocal = (spec: string): boolean =>
  /^(\.{1,2}([\\/]|$)|[\\/~]|file:|[A-Za-z]:[\\/])/.test(spec) ||
  /\.(tgz|tar\.gz|whl|zip)$/i.test(spec);
const isGit = (spec: string, eco: Ecosystem): boolean =>
  /^(git\+|git:|github:|gitlab:|bitbucket:|gist:)/.test(spec) ||
  /\.git([#@]|$)/.test(spec) ||
  (eco === "npm" && /^[^@./][^@/]*\/[^/]+$/.test(spec));

/** The version an npm spec asks for (`@s/x@1.2.3` → 1.2.3), following an `npm:` alias. */
function npmVersion(spec: string): string {
  const atSign = spec.indexOf("@", 1);
  if (atSign < 0) return "";
  const version = spec.slice(atSign + 1);
  return version.startsWith("npm:") ? npmVersion(version.slice(4)) : version;
}

type Verdict = "pinned" | "unpinned" | "variable";

/** Whether one spec is pinned; null when it names no registry package (a path, an archive). */
function verdict(spec: string, eco: Ecosystem): Verdict | null {
  if (isLocal(spec)) return null;
  if (spec.includes("$")) return "variable";
  if (isGit(spec, eco)) return FULL_COMMIT.test(spec) ? "pinned" : "unpinned";
  if (/^https?:\/\//.test(spec)) return null;
  const exact = eco === "npm" ? EXACT_SEMVER.test(npmVersion(spec)) : EXACT_PEP440.test(spec);
  return exact ? "pinned" : "unpinned";
}

/** The package's name without the version it asks for. */
function bareName(spec: string, eco: Ecosystem): string {
  if (eco === "pypi") return spec.split(/[=<>!~@;]/)[0];
  const atSign = spec.indexOf("@", 1);
  return atSign < 0 ? spec : spec.slice(0, atSign);
}

function finding(
  where: string,
  file: string,
  i: Install,
  spec: string,
  v: Verdict,
): SecurityCheckResult {
  const name = bareName(spec, i.eco);
  const pin = i.eco === "npm" ? `${name}@<exact version>` : `${name}==<exact version>`;
  const lockfile =
    i.eco === "npm"
      ? "declare it in package.json and install from the lockfile with `npm ci`"
      : "list it in a requirements file with hashes and install it with `pip install --require-hashes -r`";
  const variable = v === "variable";
  return {
    category: "supply-chain",
    name: `${variable ? "unverifiable" : "unpinned"} install ${spec} (${file})`,
    status: "warn",
    severity: variable ? "low" : "medium",
    detail: variable
      ? `${where}: \`${spec}\` is installed by \`${i.manager}\` from a variable, so kit cannot see whether it names an exact version`
      : `${where}: \`${spec}\` is installed by \`${i.manager}\` without an exact version, so each run takes the newest matching release, with no cooling period (Shai-Hulud class)`,
    suggestion: `pin it (\`${pin}\`), or ${lockfile}`,
    rule: UNPINNED_RULE,
  };
}

/** The rows for one command line: each unpinned or unverifiable spec it installs. */
function rowsOf(text: string, where: string, file: string): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const install of simpleCommands(text).map(installOf)) {
    for (const spec of install?.specs ?? []) {
      const v = install && verdict(spec, install.eco);
      if (install && v && v !== "pinned") rows.push(finding(where, file, install, spec, v));
    }
  }
  return rows;
}

/** Flag packages installed or run by name without an exact version in `run:` steps. Pure. */
export function auditUnpinnedInstalls(content: string, file: string): SecurityCheckResult[] {
  const out = new Map<string, SecurityCheckResult>();
  for (const step of parseSteps(content)) {
    for (const cmd of runCommands(step)) {
      for (const row of rowsOf(cmd.text, at(file, cmd.line), file)) {
        if (!out.has(row.name)) out.set(row.name, row);
      }
    }
  }
  return [...out.values()];
}
