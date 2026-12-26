/**
 * Two ways an agent's shell command sends a secret off the machine, which `gate-bash` passed with
 * exit 0 (kit-research attack-detection D2 and anthropics-launch; decision sweep 2026-12-04 item
 * 1.10).
 *
 * 1. The cloud metadata service (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`)
 *    hands out the instance's cloud credentials. An agent has no debugging use for it. Hosts are
 *    read the way `gate-egress` reads them (broker/extract.ts: URLs anywhere, and the target of
 *    curl, wget, nc, ssh, PowerShell's web cmdlets and the rest), plus every operand of a network
 *    tool (httpie, xh, socat `TCP:host:port`, curl `--resolve`). The WHATWG URL parser normalises
 *    decimal (`2852039166`), hex (`0xa9fea9fe`), octal and short (`169.254.43518`) IPv4 forms and
 *    IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`), so each is the same address. Not seen: a name
 *    that resolves to the address (a wildcard DNS name, `/etc/hosts`), a host built at run time
 *    (variables, `$(…)` output, files), a redirect from another host, a program that opens its
 *    own socket without a literal address, the bare GCP name `metadata`, and other providers'
 *    addresses (ECS `169.254.170.2`, Alibaba `100.100.100.200`).
 * 2. An env file as a request body or upload: curl `-d`, `--data-binary` and the other `--data` forms, or `--json`, with `@file`, `-F name=@file` or
 *    `name=<file`, `-T/--upload-file`; wget `--post-file`/`--body-file`; httpie and xh `@file`,
 *    `name@file`, `name=@file`, `name:=@file`. Refused for any harness, egress gate or not. And
 *    a shell redirect (`>`, `>>`, `>|`, `&>`, `n>`) or `tee` that writes into an env file, also
 *    whether or not `gate-egress` is wired: gate-env reads Write/Edit only, so the shell was the
 *    way around it (`printenv >> .env` puts every secret of the session in the file). In a script
 *    file, one in the script's own `mktemp -d` only gets a notice (install-gate-script-temp).
 *
 * "Env file" is gate-env's own list (`isEnvFile`: `.env`, `.env.*`, `.envrc`, templates such as
 * `.env.example` exempt). A credential store sent the same way is refused too
 * (kit-research `forge-datalog-runtime-monitor-vs-kit`: `cat ~/.git-credentials` was refused, yet
 * `curl -T ~/.git-credentials …` passed): `isCredentialFile`, the token files `gate-bash` refuses
 * to print plus SSH private keys. Read without execution. Pure.
 */
import type { Refusal } from "./install-gate-next-step.js";
import { extractHostsFromCommand } from "./broker/extract.js";
import { isEnvFile } from "./env-write-gate.js";
import { isCredentialFile } from "./install-gate-credential-files.js";
import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import { segmentWords } from "./install-gate-irreversible.js";
import { warnsOnly } from "./install-gate-script-rule.js";
import { OWN_TEMP } from "./install-gate-script-temp.js";
import { shellSegments, shellWords, substitutionBodies } from "./install-gate-words.js";

const METADATA_HOSTS = new Set([
  "169.254.169.254",
  "[fd00:ec2::254]",
  "[::ffff:a9fe:a9fe]",
  "[::a9fe:a9fe]",
  "[64:ff9b::a9fe:a9fe]",
  "metadata.google.internal",
]);

const NETWORK_TOOLS = new Set([
  "curl",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "telnet",
  "http",
  "https",
  "xh",
  "xhs",
  "httpie",
  "aria2c",
  "invoke-webrequest",
  "invoke-restmethod",
  "iwr",
  "irm",
]);
const HTTPIE = new Set(["http", "https", "xh", "xhs", "httpie"]);

/** The normalised host a word names, read as a URL or a bare host; null when it names none. */
export function hostOf(word: string): string | null {
  const bare = word
    .replace(/^tcp[46]?(?:-connect)?:/i, "")
    .replace(/^\[?([^\]]*:[^\]]*:[^\]]*)\]?$/, "[$1]");
  for (const text of word.includes("://") ? [word] : [`http://${bare}`, `http://${word}`]) {
    try {
      const h = new URL(text).hostname.toLowerCase().replace(/\.$/, "");
      if (h) return h;
    } catch {
      /* not a host */
    }
  }
  return null;
}

/** The candidate hosts in one operand: the word, each `=`/`,` part, and the last `:` part. */
function operandHosts(word: string): string[] {
  const parts = new Set([word, ...word.split(/[=,]/)]);
  if (!word.includes("://") && !word.includes("["))
    parts.add(word.slice(word.lastIndexOf(":") + 1));
  return [...parts].map(hostOf).filter((h): h is string => h !== null);
}

const isSecretFile = (path: string) => isEnvFile(path) || isCredentialFile(path);

/** The env file or credential store a data operand names, or null. */
function envOperand(tool: string, words: string[], i: number): string | null {
  const word = words[i]!;
  const next = words[i + 1] ?? "";
  const value = (flags: RegExp) => {
    const m = flags.exec(word);
    return m ? (m[1] ?? next) : null;
  };
  const candidates: (string | null)[] = [];
  if (tool === "curl") {
    candidates.push(value(/^(?:-T|--upload-file)(?:=?(.+))?$/));
    const data = value(
      /^(?:-d|-F|--data(?:-binary|-urlencode|-ascii)?|--json|--form(?:-string)?)(?:=?(.+))?$/,
    );
    if (data !== null) candidates.push(...dataFiles(data));
  } else if (tool === "wget") {
    candidates.push(value(/^--(?:post|body)-file(?:=(.+))?$/));
  } else if (HTTPIE.has(tool) && !word.startsWith("-")) {
    candidates.push(...dataFiles(word));
  }
  const found = candidates.find((c) => c !== null && isSecretFile(c.replace(/;.*$/, "")));
  return found?.replace(/;.*$/, "") ?? null;
}

/** The files a curl/httpie data item reads: after `@` or `<` (`@f`, `n@f`, `n=@f`, `n:=@f`, `n=<f`). */
function dataFiles(item: string): string[] {
  if (item.includes("://")) return [];
  return [...item.matchAll(/(?:^|[^@])[@<]([^@<]+)$/g)].map((m) => m[1]!);
}

interface Found {
  metadata?: string;
  envData?: string;
  credentialData?: string;
}

/** The network tool a segment runs, after wrappers (`sudo`, `env`, `timeout`), and its words. */
function networkWords(words: string[]): [tool: string, words: string[]] | null {
  const at = words.findIndex((w) => NETWORK_TOOLS.has(bin(w)));
  if (at < 0 || (at > 0 && !WRAPPERS.has(bin(words[0]!)))) return null;
  return [bin(words[at]!), words.slice(at)];
}

function inWords(words: string[]): Found | null {
  const net = networkWords(words);
  if (!net) return null;
  const [tool, rest] = net;
  for (let i = 1; i < rest.length; i++) {
    const env = envOperand(tool, rest, i);
    if (env) {
      const named = `${rest[0]} ${rest[i]}${env === rest[i + 1] ? ` ${env}` : ""}`;
      return isEnvFile(env) ? { envData: named } : { credentialData: named };
    }
    const host = operandHosts(rest[i]!).find((h) => METADATA_HOSTS.has(h));
    if (host) return { metadata: host };
  }
  return null;
}

function inText(text: string, depth: number): Found | null {
  for (const host of extractHostsFromCommand(text)) {
    if (METADATA_HOSTS.has(host.replace(/\.$/, ""))) return { metadata: host };
  }
  for (const segment of shellSegments(text)) {
    const words = segmentWords(segment);
    const found = inWords(words);
    if (found) return found;
    if (depth < MAX_DEPTH && words.some((w) => SHELLS.has(bin(w)) || bin(w) === "eval")) {
      for (const arg of words.filter((w) => /\s/.test(w))) {
        const inner = inText(arg, depth + 1);
        if (inner) return inner;
      }
    }
  }
  if (depth >= MAX_DEPTH) return null;
  for (const body of substitutionBodies(text)) {
    const found = inText(body, depth + 1);
    if (found) return found;
  }
  return null;
}

/** Where an unquoted redirect in one raw shell word writes, or null (`>f`, `2>>f`, `x>f`, `&>f`). */
function redirectTarget(raw: string, next: string | undefined): string | null {
  let quote = "";
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]!;
    if (quote) {
      if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"') quote = c;
    else if (c === "\\") i++;
    else if (c === ">") {
      const target = raw.slice(i + 1).replace(/^[>|]/, "");
      if (target.startsWith("&")) return null; // `2>&1`, `>&2`: a descriptor, not a file
      return (target || next || "").replace(/^['"]|['"]$/g, "");
    }
  }
  return null;
}

const writtenRefusal = (path: string): Refusal => ({
  // The Write/Edit tools and `kit secrets` are the class's next step (install-gate-next-step).
  reason: `writes into ${path} through the shell, where gate-env cannot read what is written (fail-closed)`,
  refusal: "env file written through the shell",
});

/** A script's `.env` in a temporary directory of its own: a notice (install-gate-script-temp). */
function inOwnTemp(target: string): boolean {
  if (!target.startsWith(`${OWN_TEMP}/`)) return false;
  return warnsOnly({ ...writtenRefusal(target.replace(OWN_TEMP, "$(mktemp -d)")), unread: true });
}

/** The env file a shell command writes through a redirect or `tee`, or null. */
function envWrite(text: string, depth: number): string | null {
  for (const segment of shellSegments(text)) {
    const raw = shellWords(segment);
    for (let i = 0; i < raw.length; i++) {
      const target = redirectTarget(raw[i]!, raw[i + 1]);
      if (target && isEnvFile(target) && !inOwnTemp(target)) return target;
    }
    const words = segmentWords(segment);
    const tee = words.findIndex((w) => bin(w) === "tee");
    const teed =
      tee < 0
        ? undefined
        : words.slice(tee + 1).find((w) => !w.startsWith("-") && isEnvFile(w) && !inOwnTemp(w));
    if (teed) return teed;
    if (depth < MAX_DEPTH && words.some((w) => SHELLS.has(bin(w)) || bin(w) === "eval")) {
      for (const arg of words.filter((w) => /\s|>/.test(w) && !SHELLS.has(bin(w)))) {
        const inner = envWrite(arg, depth + 1);
        if (inner) return inner;
      }
    }
  }
  return null;
}

/** The gate's refusal for a metadata request, an env-file data operand or an env-file write. */
export function exfilRefusal(heredocs: { command: string; expansions: string[] }): Refusal | null {
  const texts = [heredocs.command, ...heredocs.expansions].filter((t) => t && t.length <= 100_000);
  for (const text of texts) {
    const found = inText(text, 0);
    if (found?.metadata) {
      return {
        reason: `reaches the cloud metadata service (${found.metadata}), which hands out this machine's cloud credentials; an agent has no use for it. Ask the person to run it themselves if they mean to (fail-closed)`,
        refusal: "cloud metadata service",
      };
    }
    if (found?.envData) {
      return {
        reason: `sends an env file as request data or an upload (${found.envData}); that is the project's secrets leaving the machine. Ask the person to run it themselves if they mean to (fail-closed)`,
        refusal: "env file sent as data",
      };
    }
    if (found?.credentialData) {
      return {
        reason: `sends a credential store as request data or an upload (${found.credentialData}); that is this machine's forge or SSH credentials leaving it. Ask the person to run it themselves if they mean to (fail-closed)`,
        refusal: "credential store sent as data",
      };
    }
  }
  const written = texts.map((t) => envWrite(t, 0)).find(Boolean);
  return written ? writtenRefusal(written) : null;
}
