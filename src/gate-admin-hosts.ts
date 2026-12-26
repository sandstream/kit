/**
 * `[policy].admin_hosts`: the administrative web services this project names. A write to one of them
 * from a shell command goes to a person, and is refused where nobody can answer (ADR-0012 class 5;
 * the owner's decision of 2026-12-21).
 *
 *   [policy]
 *   admin_hosts = ["api.stripe.com", "*.admin.example"]
 *
 * Only the project knows which hosts are administrative: `curl -X POST` is also how a search API is
 * read. An entry is a host, or `*.` and a domain for every host under it.
 *
 * A write is any method but GET, HEAD and OPTIONS, and a request that sends a body where the tool
 * then picks POST itself: `curl -d|-F|--json|-T`, `wget --post-data`, httpie's `name=value`. A method
 * the shell fills in later (`-X "$M"`) counts as a write.
 *
 * Read: `curl`, `wget`, httpie (`http`, `https`, `xh`) and PowerShell's `Invoke-WebRequest` and
 * `Invoke-RestMethod`, through the carriers in `gate-bash-carriers`. Not seen: a URL in a variable or
 * a config file, a request made by a program's own code, a script file or a service's own CLI (name
 * that one in `ask_commands`), and httpie's body from standard input. Pure.
 */
import { z } from "zod";
import { readThroughCarriers } from "./gate-bash-carriers.js";
import { hostOf } from "./install-gate-exfil.js";
import { bin } from "./install-gate-hooks.js";

/** A host, or `*.domain`. A URL or a port here would never match, so it does not load. */
const HOST = /^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*$/i;

export const adminHostsShape = {
  admin_hosts: z.array(z.string().trim().regex(HOST, "a host, or *.domain")).optional(),
};

const READS = /^(get|head|options)$/i;

/** The value of the last option `name` matches: its first group, or else the next word. */
function valueAfter(args: string[], name: RegExp): string | undefined {
  const at = args.map((a) => name.test(a)).lastIndexOf(true);
  return at < 0 ? undefined : (name.exec(args[at]!)?.[1] ?? args[at + 1] ?? "");
}

/** curl's short options without a value, which may stand before one with a value (`-sXPOST`). */
const FLAGS = "[sSkLvifgGjNaRqZIl0-9#]*";
const CURL_METHOD = new RegExp(`^(?:--request|-${FLAGS}X)(?:=?(.+))?$`);
const CURL_BODY = new RegExp(
  `^(?:--(?:data|json|form|upload-file)(?:-[a-z]+)?(?:=|$)|-${FLAGS}[dFT])`,
);
const CURL_GET = new RegExp(`^(?:--get|--head|-${FLAGS}[GI][a-zA-Z]*)$`);

function curlWrites(args: string[]): boolean {
  const method = valueAfter(args, CURL_METHOD);
  if (method !== undefined) return !READS.test(method);
  return args.some((a) => CURL_BODY.test(a)) && !args.some((a) => CURL_GET.test(a));
}

function wgetWrites(args: string[]): boolean {
  const method = valueAfter(args, /^--method(?:=(.*))?$/);
  if (method !== undefined) return !READS.test(method);
  return args.some((a) => /^--post-(data|file)(=|$)/.test(a));
}

/** `http POST url`, or `http url name=value`, which httpie sends as POST. `name==value` is a query. */
function httpieWrites(args: string[]): boolean {
  const words = args.filter((a) => !a.startsWith("-"));
  const method = words.find((w) => /^(get|head|options|post|put|patch|delete)$/i.test(w));
  if (method) return !READS.test(method);
  if (/[$`]/.test(words[0] ?? "")) return true;
  return (
    words.some((w) => /^[^\s:=@/?]+(:=|=(?!=)|@)/.test(w)) || args.some((a) => /^--raw/.test(a))
  );
}

function powershellWrites(args: string[]): boolean {
  const method = valueAfter(args, /^-(?:met(?:h(?:o(?:d)?)?)?|custommethod|cm)(?::(.+))?$/i);
  return method !== undefined && !READS.test(method);
}

const TOOLS = new Map<string, (args: string[]) => boolean>([
  ["curl", curlWrites],
  ["wget", wgetWrites],
  ...["http", "https", "xh", "xhs", "httpie"].map((t): [string, (args: string[]) => boolean] => [
    t,
    httpieWrites,
  ]),
  ...["invoke-webrequest", "invoke-restmethod", "iwr", "irm"].map(
    (t): [string, (args: string[]) => boolean] => [t, powershellWrites],
  ),
]);

/** Options whose value is text about the request, where a URL is not the one requested. */
const TEXT_OPTION =
  /^(-[a-zA-Z]*[dFHAeubo]|--(data|json|form|header|user-agent|referer|cookie|output|post-data|body-data)(-[a-z]+)?|-(body|headers))$/i;

function namedHost(args: string[], hosts: readonly string[]): string | null {
  for (const [i, arg] of args.entries()) {
    const word = arg.replace(/^--url=/, "");
    if (word.startsWith("-") || TEXT_OPTION.test(args[i - 1] ?? "")) continue;
    const host = hostOf(word);
    const isNamed = (entry: string) =>
      entry.startsWith("*.") ? host?.endsWith(entry.slice(1)) : host === entry;
    if (host && hosts.some((h) => isNamed(h.toLowerCase()))) return host;
  }
  return null;
}

/** The named administrative host that `command` writes to, as `curl to <host>`, or null. */
export function adminHostWrite(command: string, hosts: readonly string[]): string | null {
  if (hosts.length === 0) return null;
  return readThroughCarriers(command, {
    isTarget: (word) => TOOLS.has(bin(word)),
    read: (word, args) => {
      const host = TOOLS.get(bin(word))?.(args) ? namedHost(args, hosts) : null;
      return host ? `${bin(word)} to ${host}` : null;
    },
  });
}
