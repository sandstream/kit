/**
 * Shared hardened git argument builders for repositories kit does not trust.
 *
 * Running `git` inside an untrusted checkout can execute repository-local hooks or config
 * commands (`core.fsmonitor`, `gpg.program`, `protocol.ext`, `protocol.fd`) or interpret
 * attacker-controlled ref names beginning with `-` as options. Every untrusted-repo git call
 * should build its argv through `safeGitArgs` / `safeGitRefArgs`. Pure.
 */

const SAFE_GIT_CONFIG_FLAGS: readonly string[] = [
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.quotepath=off",
  "-c",
  "log.showSignature=false",
  "-c",
  "gpg.program=false",
  "-c",
  "protocol.ext.allow=never",
  "-c",
  "protocol.fd.allow=never",
];

export interface SafeGitOptions {
  /** Repository directory passed via `-C <dir>`. */
  cwd?: string;
  /** Disable git's pager (`--no-pager`). */
  noPager?: boolean;
}

/**
 * Build hardened `git` argv disabling repo-local executable hooks/protocols (`core.fsmonitor`,
 * `gpg.program`, `log.showSignature`, `protocol.ext`, `protocol.fd`). Pure.
 */
export function safeGitArgs(args: readonly string[], opts: SafeGitOptions = {}): string[] {
  const prefix: string[] = [];
  if (opts.noPager) prefix.push("--no-pager");
  if (opts.cwd !== undefined) prefix.push("-C", opts.cwd);
  prefix.push(...SAFE_GIT_CONFIG_FLAGS);
  return [...prefix, ...args];
}

/**
 * Build hardened `git` argv with `--end-of-options` before untrusted ref operands so a ref name
 * starting with `-` (e.g. `--upload-pack=...`) cannot be parsed as a git option. Pure.
 */
export function safeGitRefArgs(
  subcommand: readonly string[],
  refs: readonly string[],
  opts: SafeGitOptions = {},
): string[] {
  return safeGitArgs([...subcommand, "--end-of-options", ...refs], opts);
}
