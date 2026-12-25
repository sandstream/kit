/**
 * kit exec-broker: the hosts an ssh, scp or sftp command names in its `-o` options.
 *
 * `ssh -o HostName=other.example ok.example` connects to `other.example`; the word after it is only
 * a label. `ProxyJump` and `ProxyCommand` name a machine the connection passes through. `gate-egress`
 * read `-J` and the destination and none of these, so an off-scope host passed beside one in scope
 * (kit-research `eim1-incident-vs-kit`).
 *
 * Not covered: the same settings in a config file (`-F`, `~/.ssh/config`). Pure.
 */

const SSH_TOOLS = new Set(["ssh", "scp", "sftp"]);
/** `-o` alone or after options that take no value (`-vNo ProxyJump=h`), with an attached value. */
const OPTION = /^-[1246AaCfGgKkMNnqrsTtVvXxYy]*o(.*)$/s;

/** What the `-o` options name: hosts, and command lines ssh runs to make the connection. */
export function sshOptionTargets(
  tool: string,
  args: readonly string[],
): { hosts: string[]; programs: string[] } {
  const hosts: string[] = [];
  const programs: string[] = [];
  if (!SSH_TOOLS.has(tool)) return { hosts, programs };
  for (let i = 0; i < args.length; i++) {
    const option = OPTION.exec(args[i]!);
    if (!option) continue;
    const setting = /^\s*(\w+)(?:\s*=\s*|\s+)(.+)$/s.exec(option[1] || (args[++i] ?? ""));
    const name = setting?.[1]!.toLowerCase();
    if (name === "hostname") hosts.push(setting![2]!);
    if (name === "proxyjump") hosts.push(...setting![2]!.split(","));
    if (name === "proxycommand") programs.push(setting![2]!);
  }
  return { hosts, programs };
}
