/**
 * kit exec-broker — the targets of command-line mail tools.
 *
 * `mail -s audit auditor@other.example < notes.md` passed `gate-egress` with no verified scope
 * (kit-research `forge-datalog-runtime-monitor-vs-kit`): a mail tool sends a file off the machine
 * as surely as `curl -T` does, but names its target as an address, not a URL or a bare host. It
 * was a declared limit of `bare-hosts.ts` ("a tool not listed here").
 *
 * The target of `mail`, `mailx`, `Mail`, `s-nail`, `mutt`, `sendmail` and `msmtp` is the domain of
 * each recipient address (`user@host`, also in `Name <user@host>` and comma lists): positionals
 * and the cc/bcc options. `swaks` names its recipients with `--to` and its relay with `--server`,
 * and both are read; so is `msmtp --host`. A local user (`root`) names no host. A recipient the gate
 * cannot read (`x@$HOST`, an address in a variable) is a target no scope entry matches, so it is
 * denied, as an unreadable curl glob is.
 *
 * Recipients read from the message (`sendmail -t`, `mailx -t`, `msmtp -t`/`--read-recipients`,
 * `sendmail -bs`) are read from what the tool gets on stdin when the command spells it out: a
 * here-string, a literal `echo`/`printf` piped in, or a here-document (`To:`, `Cc:`, `Bcc:` and
 * `RCPT TO:` lines). From a file or another program they cannot be read, and the command is denied
 * (fail closed). `mutt -H draft` reads its recipients from a file, and is denied the same way.
 *
 * Still not read: the relay a tool is configured with (`~/.msmtprc`, `~/.muttrc`, `mta=` in
 * `~/.mailrc`); the scope names the recipient's domain, which is what leaves. Pure.
 */
/** `bare-hosts.ts`'s `bareTargetHost`, passed in so the two modules do not import each other. */
export type HostOf = (word: string, ranges?: boolean) => string | null;

interface MailSpec {
  /** Options that consume the next word as a value that is not a target. */
  values: string;
  /** Options whose value lists recipient addresses. */
  recipients: string;
  /** Options whose value is a host the tool connects to. */
  server?: string;
  /** Options that make the tool read its recipients from the message on stdin. */
  headers?: string;
  /** Positional words are recipients. */
  positional: boolean;
  /** An option whose values run until `--` (mutt's `-a file…`). */
  untilDashes?: string;
  /** Options that read recipients from a file named by the next word (mutt's `-H draft`). */
  draft?: string;
}

const MAILX: MailSpec = {
  values: "-s -r -a -A -q -u -S -X -Y -L -O -T --subject --from-address --attach --set",
  recipients: "-c -b",
  headers: "-t",
  positional: true,
};
const MUTT: MailSpec = {
  values: "-s -i -F -e -f -m -Q -d -D",
  recipients: "-c -b",
  positional: true,
  untilDashes: "-a",
  draft: "-H",
};
const SENDMAIL: MailSpec = {
  values: "-f -F -r -O -X -C -N -R -V -B -L -h -p",
  recipients: "",
  headers: "-t -bs",
  positional: true,
};
const MSMTP: MailSpec = {
  values:
    "-a -C -f -N -X -L --account --file --from --dsn-notify --dsn-return --logfile --port --timeout --auth --user --passwordeval --tls --tls-starttls --tls-trust-file --domain --protocol --source-ip --proxy-port",
  recipients: "",
  server: "--host --proxy-host",
  headers: "-t --read-recipients",
  positional: true,
};
const SWAKS: MailSpec = {
  values:
    "-f --from -p --port -h --helo --ehlo -d --data --body --header --attach --attach-type --attach-name --add-header --ah --protocol -a --auth -au --auth-user -ap --auth-password --tls-protocol --local-interface -li --timeout --copy-routing",
  recipients: "-t --to -to --cc --bcc",
  server: "-s --server -server",
  positional: false,
};

const MAIL_TOOLS: Record<string, MailSpec> = {
  mail: MAILX,
  mailx: MAILX,
  "s-nail": MAILX,
  nail: MAILX,
  mutt: MUTT,
  sendmail: SENDMAIL,
  msmtp: MSMTP,
  swaks: SWAKS,
};

const has = (list: string | undefined, flag: string) => (list ?? "").split(" ").includes(flag);
const HEADER_LINE = /^[ \t]*(?:to|cc|bcc|rcpt to)[ \t]*:(.*)$/gim;

/** Add the host of each address in `text`; an address whose domain is not host-shaped fails closed. */
function addAddressHosts(text: string, hosts: Set<string>, hostOf: HostOf): void {
  for (const piece of text.split(/[\s,;]+/)) {
    const unreadable = `${piece} (unreadable mail recipient)`;
    if (/[$`]/.test(piece)) hosts.add(unreadable);
    const at = piece.lastIndexOf("@");
    if (at < 0 || /[$`]/.test(piece)) continue;
    const domain = piece.slice(at + 1).replace(/[>)"'\]]+$/, "");
    hosts.add(hostOf(domain, false) ?? unreadable);
  }
}

/** The recipients on the message the tool reads from stdin, or a target that fails closed. */
function addHeaderHosts(
  tool: string,
  input: string | null,
  hosts: Set<string>,
  hostOf: HostOf,
): void {
  const lines = input === null ? [] : [...input.matchAll(HEADER_LINE)].map((m) => m[1]!);
  if (lines.length === 0) {
    hosts.add(`${tool} (recipients read from the message, not readable here)`);
    return;
  }
  for (const line of lines) addAddressHosts(line, hosts, hostOf);
}

/** `--opt=value` as [flag, value]; else [word, undefined]. */
function splitInline(word: string): [string, string | undefined] {
  const m = /^(--?[A-Za-z][\w-]*)=(.*)$/s.exec(word);
  return m ? [m[1]!, m[2]!] : [word, undefined];
}

interface Read {
  recipients: string[];
  servers: string[];
  headers: boolean;
  draft: boolean;
}

/** The option an argument names, and its attached value (`-fuser@h`, `--to=x@h`). */
function optionOf(spec: MailSpec, raw: string): { flag: string; value?: string } {
  const [flag, inline] = splitInline(raw);
  const known = (f: string) => takesValue(spec, f) || has(spec.untilDashes, f);
  if (inline !== undefined || known(flag) || has(spec.headers, flag) || raw.startsWith("--")) {
    return { flag, value: inline };
  }
  const short = raw.slice(0, 2);
  return known(short) ? { flag: short, value: raw.slice(2) } : { flag: raw };
}

/** Whether an option consumes a value (attached or the next word). */
function takesValue(spec: MailSpec, flag: string): boolean {
  return [spec.values, spec.recipients, spec.server, spec.draft].some((list) => has(list, flag));
}

function takeOption(spec: MailSpec, flag: string, value: string, read: Read): void {
  if (has(spec.recipients, flag)) read.recipients.push(value);
  else if (has(spec.server, flag)) read.servers.push(value);
  else if (has(spec.draft, flag)) read.draft = true;
}

/** Read the option at `args[i]` into `read`; the index of the last word it consumed. */
function readOptionAt(spec: MailSpec, args: readonly string[], i: number, read: Read): number {
  const { flag, value } = optionOf(spec, args[i]!);
  if (has(spec.headers, flag)) read.headers = true;
  if (has(spec.untilDashes, flag)) {
    while (i + 1 < args.length && args[i + 1] !== "--") i++;
    return i;
  }
  if (!takesValue(spec, flag)) return i;
  const next = value === undefined ? i + 1 : i;
  takeOption(spec, flag, value ?? args[next] ?? "", read);
  return next;
}

/** What a mail tool's arguments name: recipients, relays, and whether stdin names more. */
function readArgs(spec: MailSpec, args: readonly string[]): Read {
  const read: Read = { recipients: [], servers: [], headers: false, draft: false };
  for (let i = 0; i < args.length; i++) {
    const raw = args[i]!;
    const positional = raw === "--" ? args.slice(i + 1) : [raw];
    if (raw === "--" || !raw.startsWith("-") || raw === "-") {
      if (spec.positional) read.recipients.push(...positional);
      if (raw === "--") break;
      continue;
    }
    i = readOptionAt(spec, args, i, read);
  }
  return read;
}

/**
 * Add the hosts a mail tool sends to. `input` is the text the command gives it on stdin when it
 * is spelled out (a here-string, a literal `echo`/`printf` piped in, a here-document), else null.
 * Returns false when `tool` is not a mail tool.
 */
export function addMailHosts(
  tool: string,
  args: readonly string[],
  input: string | null,
  hosts: Set<string>,
  hostOf: HostOf,
): boolean {
  const spec = Object.hasOwn(MAIL_TOOLS, tool) ? MAIL_TOOLS[tool] : undefined;
  if (!spec) return false;
  const read = readArgs(spec, args);
  for (const r of read.recipients) addAddressHosts(r, hosts, hostOf);
  for (const s of read.servers) hosts.add(hostOf(s) ?? `${s} (unreadable mail server)`);
  if (read.headers) addHeaderHosts(tool, input, hosts, hostOf);
  if (read.draft) hosts.add(`${tool} -H (recipients read from a draft file, not readable here)`);
  return true;
}
