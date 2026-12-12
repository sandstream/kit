/**
 * Pure text parsing for the `browser scripts` security row: which external scripts a page loads,
 * whether their URL is pinned, whether the page holds a card form, and whether a file declares a
 * Content-Security-Policy. Text in, facts out: no filesystem, no network.
 */

export interface ScriptTag {
  /** The literal `src` value as written. */
  src: string;
  /** True when the tag carries an `integrity` attribute. */
  integrity: boolean;
  /** One-based physical line of the opening script tag. */
  line: number;
}

/** How a CDN URL names its version. `vendor` is a third-party URL that is not an npm CDN. */
export type UrlPin = "pinned" | "mutable" | "vendor";

export interface ScriptUrl {
  host: string;
  pin: UrlPin;
  /** Why a mutable URL is mutable: `@latest`, `no version`, or the range such as `@18`. */
  reason?: string;
}

// `<script ...>` in HTML and templates (in any case, as HTML allows), and `<script ...>` and
// Next's `<Script ...>` in JSX. A JSX attribute in braces may hold `>` (an arrow function), so
// braces are matched one level deep.
const SCRIPT_TAG = /<script\b((?:[^>{}]|\{[^{}]*\})*)>/gi;
const SRC_ATTR =
  /(?:^|\s)src\s*=\s*(?:"([^"]*)"|'([^']*)'|\{\s*["'`]([^"'`$]*)["'`]\s*\}|([^\s"'{}>]+))/i;
const INTEGRITY_ATTR = /(?:^|\s)integrity\s*=/i;

function lineNumberAt(text: string): (offset: number) => number {
  const breaks = text.matchAll(/\r\n?|\n/g);
  let next = breaks.next().value;
  let line = 1;
  return (offset) => {
    while (next && next.index + next[0].length <= offset) {
      line++;
      next = breaks.next().value;
    }
    return line;
  };
}

/** Every `<script src>` / `<Script src>` whose src is a literal string. */
export function extractScriptTags(text: string): ScriptTag[] {
  const tags: ScriptTag[] = [];
  const lineAt = lineNumberAt(text);
  for (const match of text.matchAll(SCRIPT_TAG)) {
    const attrs = match[1] ?? "";
    const src = SRC_ATTR.exec(attrs);
    const value = src ? (src[1] ?? src[2] ?? src[3] ?? src[4] ?? "").trim() : "";
    if (value)
      tags.push({ src: value, integrity: INTEGRITY_ATTR.test(attrs), line: lineAt(match.index) });
  }
  return tags;
}

type HtmlTag = { name: string; attributes: string; offset: number };

const RAW_HTML_ELEMENTS = new Set([
  "script",
  "style",
  "textarea",
  "title",
  "iframe",
  "xmp",
  "noembed",
  "noframes",
]);
const HTML_ATTR =
  /([^\t\n\f\r "'<>/=]+)(?:[\t\n\f\r ]*=[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r >]+)))?/g;

function endOfHtmlTag(text: string, start: number): number {
  let quote = "";
  for (let i = start; i < text.length; i++) {
    const char = text[i];
    if (quote) {
      if (char === quote) quote = "";
    } else if (char === '"' || char === "'") quote = char;
    else if (char === ">") return i;
  }
  return -1;
}

function afterHtmlComment(text: string, start: number): number {
  if (text.startsWith(">", start)) return start + 1;
  if (text.startsWith("->", start)) return start + 2;
  const end = /--!?>/g;
  end.lastIndex = start;
  return end.test(text) ? end.lastIndex : text.length;
}

function rawHtmlClose(text: string, name: string, start: number): number {
  const close = new RegExp(`</${name}(?=[\\t\\n\\f\\r />])`, "gi");
  close.lastIndex = start;
  return close.exec(text)?.index ?? text.length;
}

function* htmlOpeningTags(text: string): Iterable<HtmlTag> {
  const opener = new RegExp("<!--|<![a-z]|<\\?|<(/?)([a-z][a-z0-9:-]*)(?=[\\t\\n\\f\\r />])", "gi");
  for (let match = opener.exec(text); match; match = opener.exec(text)) {
    const start = opener.lastIndex;
    if (match[0] === "<!--") {
      opener.lastIndex = afterHtmlComment(text, start);
      continue;
    }
    const end = endOfHtmlTag(text, start);
    if (end < 0) return;
    const name = match[2]?.toLowerCase();
    const opening = name !== undefined && match[1] !== "/";
    if (opening) yield { name, attributes: text.slice(start, end), offset: match.index };
    opener.lastIndex =
      opening && RAW_HTML_ELEMENTS.has(name) ? rawHtmlClose(text, name, end + 1) : end + 1;
  }
}

function htmlAttributes(text: string): ReadonlyMap<string, string> {
  const attributes = new Map<string, string>();
  for (const [, name, doubleQuoted, singleQuoted, bare] of text.matchAll(HTML_ATTR)) {
    const key = name.toLowerCase();
    if (!attributes.has(key)) attributes.set(key, doubleQuoted ?? singleQuoted ?? bare ?? "");
  }
  return attributes;
}

/** Evidence from literal HTML tags. Executable template and JSX syntax uses the other readers. */
export function parseLiteralHtml(text: string): {
  scripts: ScriptTag[];
  cardInput: boolean;
  csp: boolean;
} {
  const scripts: ScriptTag[] = [];
  const lineAt = lineNumberAt(text);
  let cardInput = false;
  let csp = false;
  for (const { name, attributes, offset } of htmlOpeningTags(text)) {
    switch (name) {
      case "script": {
        const attrs = htmlAttributes(attributes);
        const src = attrs.get("src")?.trim();
        if (src)
          scripts.push({
            src,
            integrity: Boolean(attrs.get("integrity")?.trim()),
            line: lineAt(offset),
          });
        break;
      }
      case "input":
        cardInput ||= isHtmlCardInput(htmlAttributes(attributes));
        break;
      case "meta":
        csp ||= isHtmlCsp(htmlAttributes(attributes));
        break;
    }
  }
  return { scripts, cardInput, csp };
}

/** True for `http://`, `https://` and protocol-relative `//host` sources; relative paths are same-origin. */
export function isExternalSrc(src: string): boolean {
  return /^(?:https?:)?\/\/[^/]/i.test(src);
}

const EXACT_VERSION = /^v?\d+\.\d+\.\d+(?:[-+][\w.]+)?$/;

function judgeVersion(version: string | undefined): Pick<ScriptUrl, "pin" | "reason"> {
  if (version === undefined || version === "") return { pin: "mutable", reason: "no version" };
  if (EXACT_VERSION.test(version)) return { pin: "pinned" };
  if (/^[a-z]/i.test(version)) return { pin: "mutable", reason: `@${version}` };
  return { pin: "mutable", reason: `range @${version}` };
}

/** `[@scope/]name[@version]` at the start of an npm CDN path. */
function npmPin(path: string): Pick<ScriptUrl, "pin" | "reason"> {
  const spec = /^(@[^/@]+\/[^/@]+|[^/@]+)(?:@([^/]*))?/.exec(path);
  const version = spec?.[2];
  if (version === undefined) return judgeVersion(undefined);
  try {
    return judgeVersion(decodeURIComponent(version));
  } catch {
    return { pin: "mutable", reason: "invalid version encoding" };
  }
}

const NPM_CDN: { host: RegExp; prefix: RegExp }[] = [
  { host: /^unpkg\.com$/i, prefix: /^\// },
  { host: /^cdn\.jsdelivr\.net$/i, prefix: /^\/(?:npm\/|gh\/[^/]+\/)/ },
  { host: /^esm\.sh$/i, prefix: /^\/(?:v\d+\/)?/ },
  { host: /^cdn\.skypack\.dev$/i, prefix: /^\// },
];

function cdnjsVersion(path: string): string | undefined {
  const version = /^\/ajax\/libs\/[^/]+\/([^/]+)\//.exec(path)?.[1];
  return version && /^\d/.test(version) ? version : undefined;
}

/** Classify an external script URL; null when it cannot be parsed as a URL. */
export function classifyScriptUrl(src: string): ScriptUrl | null {
  let url: URL;
  try {
    url = new URL(src.startsWith("//") ? `https:${src}` : src);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (/^cdnjs\.cloudflare\.com$/i.test(host))
    return { host, ...judgeVersion(cdnjsVersion(url.pathname)) };
  const cdn = NPM_CDN.find((c) => c.host.test(host) && c.prefix.test(url.pathname));
  if (!cdn) return { host, pin: "vendor" };
  return { host, ...npmPin(url.pathname.replace(cdn.prefix, "")) };
}

// Hosts that serve hosted payment fields. Loading them on a checkout page is the fix this row
// recommends, so they are not counted as third-party code beside a card form.
const PAYMENT_HOSTS = new Set([
  "js.stripe.com",
  "checkout.stripe.com",
  "js.braintreegateway.com",
  "www.paypal.com",
  "www.paypalobjects.com",
  "pay.google.com",
  "applepay.cdn-apple.com",
  "js.squareup.com",
  "web.squarecdn.com",
  "sandbox.web.squarecdn.com",
  "checkoutshopper-live.adyen.com",
  "checkoutshopper-test.adyen.com",
  "cdn.checkout.com",
  "js.authorize.net",
  "jstest.authorize.net",
  "js.recurly.com",
  "js.chargebee.com",
]);

export function isPaymentProviderHost(host: string): boolean {
  return PAYMENT_HOSTS.has(host.toLowerCase());
}

const CARD_AUTOCOMPLETE =
  /\bautoComplete\s*=\s*\{?\s*["'`]\s*cc-(?:number|csc|exp(?:-month|-year)?)\b/i;
const INPUT_TAG = /<input\b[^>]*>/gi;
const CARD_NAME_VALUE =
  /card[-_ ]?(?:number|num|no)|cc[-_]?(?:number|num)|cvc|cvv|csc|card[-_]?code|security[-_]?code/i;
const CARD_NAME = new RegExp(
  String.raw`(?:^|\s)(?:name|id)\s*=\s*\{?\s*["'\x60][^"'\x60]*(?:${CARD_NAME_VALUE.source})[^"'\x60]*["'\x60]`,
  "i",
);

function isHtmlCardInput(attrs: ReadonlyMap<string, string>): boolean {
  return (
    /^\s*cc-(?:number|csc|exp(?:-month|-year)?)\b/i.test(attrs.get("autocomplete") ?? "") ||
    CARD_NAME_VALUE.test(attrs.get("name") ?? "") ||
    CARD_NAME_VALUE.test(attrs.get("id") ?? "")
  );
}

function isHtmlCsp(attrs: ReadonlyMap<string, string>): boolean {
  return (
    attrs.get("http-equiv")?.trim().toLowerCase() === "content-security-policy" &&
    Boolean(attrs.get("content")?.trim())
  );
}

/** True when the text holds a card input: a `cc-*` autocomplete, or an input named for card number / CVC / CVV. */
export function hasPaymentForm(text: string): boolean {
  if (CARD_AUTOCOMPLETE.test(text)) return true;
  for (const input of text.matchAll(INPUT_TAG)) if (CARD_NAME.test(input[0])) return true;
  return false;
}

/** True when the text declares a Content-Security-Policy (meta tag, header config or server code). */
export function declaresCsp(text: string): boolean {
  // Report-Only enforces nothing; helmet() sets a policy by default.
  return (
    /content-security-policy(?!-report-only)/i.test(text) ||
    /\b(?:contentSecurityPolicy|helmet\()/.test(text)
  );
}
