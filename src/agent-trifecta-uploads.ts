/**
 * Bash grants that send data off the machine without a network command kit already counts.
 *
 * Anthropic's guide warns that `Bash(git push *)` "also matches `git push --force`"
 * (kit-research `claude-code-best-practices-rethink-vs-kit`). `kit agent-audit` listed it, and
 * `Bash(gh api *)`, as `[narrow]`; `Bash(npm publish *)` was narrow too. A push sends the
 * repository to a remote, a publish uploads a package, and a wildcard `gh` grant can post any
 * request body to GitHub and read issue and pull-request text written by others.
 *
 *   - push or publish: a way out;
 *   - `gh` with a wildcard: untrusted input and a way out. An exact `gh` command stays narrow.
 */

/** `[cli, subcommand…]` prefixes whose grant uploads: the words must start the command. */
const UPLOADS: readonly (readonly string[])[] = [
  ["git", "push"],
  ["npm", "publish"],
  ["pnpm", "publish"],
  ["bun", "publish"],
  ["yarn", "publish"],
  ["yarn", "npm", "publish"],
  ["cargo", "publish"],
  ["twine", "upload"],
  ["docker", "push"],
  ["podman", "push"],
];

const startsWith = (words: string[], prefix: readonly string[]): boolean =>
  prefix.every((w, i) => words[i] === w);

/** The legs an upload grant holds, or null when it is not one. `arg` is the text inside `Bash(…)`. Pure. */
export function uploadLegs(arg: string | null): { vector: boolean; egress: boolean } | null {
  if (arg === null) return null;
  const words = arg.replace(/:\*$/, " *").split(/\s+/).filter(Boolean);
  if (UPLOADS.some((prefix) => startsWith(words, prefix))) return { vector: false, egress: true };
  if (words[0] === "gh" && arg.includes("*")) return { vector: true, egress: true };
  return null;
}
