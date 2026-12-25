/**
 * Which commands run kit, and which programs certainly do not.
 *
 * `kitArguments` finds kit behind its own names, a package runner and `node <entry file>`, and gives
 * the arguments kit reads. `runsNoKit` is the other way round: it says yes only for a program on a
 * short list, so an unknown one, a shell, or a runner of project scripts (`npm test`) is never taken
 * for harmless. Read without execution. Pure.
 */
import { bin } from "./install-gate-hooks.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";

const KIT_NAMES = new Set(["kit", "sandstream-kit"]);
const KIT_PACKAGE = /^(?:sandstream-kit|kit)(?:@\S*)?$/;
const PACKAGE_RUNNERS = ["npx", "pnpx", "bunx", "npm", "pnpm", "yarn", "bun", "corepack"];
const NODE_LIKE = ["node", "nodejs", "tsx", "bun", "deno"];
/** kit's entry files (`dist/cli.js`, `~/.kit/…`), or anything in its installed package. */
const KIT_ENTRY =
  /(?:^|[\\/])(?:cli|gate|kit)\.[cm]?[jt]s$|(?:^|[\\/])(?:sandstream-kit|\.kit)(?:[\\/@]|$)/i;

/** The command heads that can start kit. */
export const KIT_HEADS = [...KIT_NAMES, ...PACKAGE_RUNNERS, ...NODE_LIKE];

/** The program a word names: no folder, no `.exe`, `.cmd` or `.ps1`. */
export const program = (word: string): string => bin(word).replace(/\.(?:cmd|ps1|bat)$/, "");

/** The arguments after the last of the words at the start that `names` accepts, or null. */
function after(args: readonly string[], names: (word: string) => boolean): string[] | null {
  let at = args.findIndex(names);
  if (at < 0) return null;
  while (names(args[at + 1] ?? "")) at++; // `npx -p sandstream-kit kit env …`
  return args.slice(at + 1);
}

/** The arguments kit gets when `words` start it, or null when they do not. */
export function kitArguments(words: readonly string[]): string[] | null {
  const head = program(words[0] ?? "");
  const args = words.slice(1);
  if (KIT_NAMES.has(head)) return args;
  const script = NODE_LIKE.includes(head) ? after(args, (w) => KIT_ENTRY.test(w)) : null;
  if (script) return script;
  return PACKAGE_RUNNERS.includes(head) ? after(args, (w) => KIT_PACKAGE.test(w)) : null;
}

/** Test runners and checkers: they run the project's own code, and no command of the caller's. */
const PROGRAMS = new Set([
  ...["node", "nodejs", "tsx", "python", "python3"],
  ...["pytest", "vitest", "jest", "mocha", "ava", "tsc", "eslint", "prettier"],
]);
const INTERPRETERS = /^(?:node|nodejs|tsx|python3?)$/;
/** Options of an interpreter whose next word is their value. */
const VALUE_OPTION =
  /^(?:-r|--require|--import|--loader|--experimental-loader|--conditions|-C|-W|-X)$/;
const SCRIPT_FILE = /^[\w./@+~-]+\.(?:[cm]?[jt]s|py)$/;

/** `node --test …`, `node x.js`, `python3 -m pytest`: a file kit can name, and not kit's own. */
function runsNamedFile(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--test") return true;
    if (arg === "-m") return /^(?:pytest|unittest)$/.test(args[i + 1] ?? "");
    if (/^(?:-[a-z]*[ecp]|--eval|--print|--run|-)(?:=|$)/.test(arg)) return false; // code, not a file
    if (VALUE_OPTION.test(arg)) i++;
    else if (!arg.startsWith("-")) return SCRIPT_FILE.test(arg) && !KIT_ENTRY.test(arg);
  }
  return false;
}

/**
 * Do `words`, with their `NAME=value` and wrappers (`env`, `timeout`), run one program kit can read
 * that is not kit and starts no command it is given?
 */
export function runsNoKit(words: readonly string[]): boolean {
  let start = 0;
  while (start < words.length && /^[A-Za-z_]\w*=/.test(words[start]!)) start++;
  const { argv, unverifiable } = unwrapCommandWrappers(words.slice(start));
  const head = program(argv[0] ?? "");
  if (unverifiable.length > 0 || !PROGRAMS.has(head)) return false;
  return !INTERPRETERS.test(head) || runsNamedFile(argv.slice(1));
}
