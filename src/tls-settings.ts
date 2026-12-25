/**
 * The lowest TLS version a project's code and nginx files allow, for the `crypto inventory` row.
 *
 * NSA's post-quantum advisory puts TLS settings next after the inventory (kit-research
 * `oncd-nsa-cisa-ai-crypto-statement-vs-kit`), and kit named algorithms only. TLS 1.0 and 1.1 are
 * deprecated by RFC 8996, so a setting that allows less than 1.2 warns; the owner chose a warning.
 *
 * Reads literals, one line at a time. Not seen: a version held in a variable, a library's or proxy's
 * default, Apache and cloud load balancers. Comment lines are skipped. Pure.
 */
export interface TlsSetting {
  file: string;
  line: number;
  /** The lowest version the line allows, e.g. `TLS 1.0` or `SSL 3.0`. */
  lowest: string;
  /** Under TLS 1.2. */
  old: boolean;
}

/** One way to write a TLS version: the files it is read in, and the text whose group names it. */
type Form = readonly [ext: RegExp, re: RegExp];

const JS = /\.[cm]?[jt]sx?$/i;
const FORMS: readonly Form[] = [
  [JS, /\b(?:minVersion|maxVersion|DEFAULT_MIN_VERSION)\s*[:=]\s*["'`](TLSv1(?:\.\d)?)["'`]/g],
  [JS, /\bsecureProtocol\s*:\s*["'`]((?:TLSv1(?:_\d)?|SSLv[23]))_(?:\w+_)?method["'`]/g],
  [/\.py$/i, /\b(?:ssl\.)?PROTOCOL_(TLSv1(?:_\d)?|SSLv[23])\b/g],
  [/\.py$/i, /\bTLSVersion\.(TLSv1(?:_\d)?|SSLv3)\b/g],
  [/\.go$/i, /\b(?:Min|Max)Version\s*[:=]\s*tls\.Version(TLS1\d|SSL30)\b/g],
  [/\.rb$/i, /\bOpenSSL::SSL::(TLS1(?:_\d)?|SSL3)_VERSION\b/g],
  [/\.cs$/i, /\b(?:SslProtocols|SecurityProtocolType)\.(Tls(?:1\d)?|Ssl3)\b/g],
  [/\.(?:java|kt|kts|scala)$/i, /\bSSLContext\.getInstance\(\s*"(TLSv1(?:\.\d)?|SSLv3)"/g],
];
const NGINX = /^\s*ssl_protocols\s+([^;#]+);/;
const COMMENT = /^\s*(?:\/\/|#|\*|\/\*)/;

/** `TLSv1_1`, `TLS11`, `Tls`, `TLSv1.3` or `SSL30` as [display name, sortable number]. */
function version(text: string): [string, number] {
  if (/^ssl/i.test(text)) return [/2/.test(text) ? "SSL 2.0" : "SSL 3.0", 0];
  const minor = Number(/^tlsv?1?[._]?(\d)?$/i.exec(text)?.[1] ?? 0);
  return [`TLS 1.${minor}`, 10 + minor];
}

export const isNginxConf = (name: string): boolean => /\.conf$/i.test(name);

/** Every TLS version setting in one file's text. */
export function scanTlsSettings(text: string, file: string): TlsSetting[] {
  const forms = FORMS.filter(([ext]) => ext.test(file));
  const nginx = isNginxConf(file);
  const out: TlsSetting[] = [];
  if (!nginx && forms.length === 0) return out;
  text.split("\n").forEach((raw, i) => {
    if (COMMENT.test(raw)) return;
    const found = nginx
      ? (NGINX.exec(raw)?.[1]?.trim().split(/\s+/) ?? [])
      : forms.flatMap(([, re]) => [...raw.matchAll(re)].map((m) => m[1]!));
    const lowest = found.map(version).sort((a, b) => a[1] - b[1])[0];
    if (lowest) out.push({ file, line: i + 1, lowest: lowest[0], old: lowest[1] < 12 });
  });
  return out;
}
