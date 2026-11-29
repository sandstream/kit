const PACKAGE_NAME = /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i;
const PIN = /^[ \t]*([a-z0-9._-]+)[ \t]*==[ \t]*([^ \t]+)[ \t]*$/i;
// PEP 440 spellings accepted by packaging.version.Version in the static collector.
const VERSION = new RegExp(
  "^v?(?:(?<epoch>[0-9]+)!)?(?<release>[0-9]+(?:\\.[0-9]+)*)" +
    "(?:[._-]?(?<pre>alpha|a|beta|b|preview|pre|c|rc)[._-]?(?<preNum>[0-9]+)?)?" +
    "(?:-(?<postNum>[0-9]+)|[._-]?(?<post>post|rev|r)[._-]?(?<postLabelNum>[0-9]+)?)?" +
    "(?:[._-]?(?<dev>dev)[._-]?(?<devNum>[0-9]+)?)?" +
    "(?:\\+(?<local>[a-z0-9]+(?:[._-][a-z0-9]+)*))?$",
  "i",
);
const PRE_RELEASE: Record<string, string> = {
  alpha: "a",
  beta: "b",
  preview: "rc",
  pre: "rc",
  c: "rc",
};
const UNSUPPORTED_PIN =
  "only flat name==version pins are supported, without options, URLs, extras or markers";
const MAX_VERSION_LENGTH = 1024;

export type PythonPin = { version: string; line: number };
export type PythonPins = Map<string, PythonPin>;

export function normalizedPythonPackageName(name: unknown): string | undefined {
  if (typeof name !== "string" || !PACKAGE_NAME.test(name)) return undefined;
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

function decimal(digits: string): string {
  return digits.replace(/^0+(?=[0-9])/, "");
}

function normalizedVersionSuffix(parts: Record<string, string>): string {
  let suffix = "";
  const pre = parts.pre?.toLowerCase();
  if (pre) suffix += (PRE_RELEASE[pre] ?? pre) + decimal(parts.preNum ?? "0");
  if (parts.post || parts.postNum)
    suffix += `.post${decimal(parts.postNum ?? parts.postLabelNum ?? "0")}`;
  if (parts.dev) suffix += `.dev${decimal(parts.devNum ?? "0")}`;
  if (parts.local) suffix += `+${parts.local.split(/[._-]/).map(normalizeLocalPart).join(".")}`;
  return suffix.toLowerCase();
}

export function normalizedPythonVersion(version: unknown): string | undefined {
  // Bound work on individual versions and keep numeric parts below Python's integer input limit.
  if (typeof version !== "string" || version.length > MAX_VERSION_LENGTH) return undefined;
  const parts = VERSION.exec(version)?.groups;
  if (!parts) return undefined;
  const epoch = decimal(parts.epoch ?? "0");
  const release = parts.release.split(".").map(decimal).join(".");
  const prefix = epoch === "0" ? release : `${epoch}!${release}`;
  const normalized = prefix + normalizedVersionSuffix(parts);
  return normalized.length <= MAX_VERSION_LENGTH ? normalized : undefined;
}

function normalizeLocalPart(part: string): string {
  return /^[0-9]+$/.test(part) ? decimal(part) : part;
}

function pinSyntaxError(raw: string, index: number): string | undefined {
  const encoding = index < 2 && /^[ \t]*#.*?coding[:=][ \t]*([\w.-]+)/.exec(raw)?.[1];
  if (encoding && !/^utf[-_]8$/i.test(encoding)) return "unsupported text encoding";
  if (/\\[ \t]*$/.test(raw)) return "line continuations are unsupported";
  return undefined;
}

export function parseFlatPythonPins(text: string): PythonPins | string {
  // Reject control characters and nonstandard line breaks before ignoring any comments.
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufeff]/.test(text))
    return "requirements.txt contains unsupported control characters";
  const lines = text.split(/\r\n|\r|\n/);
  const pins: PythonPins = new Map();
  for (const [index, raw] of lines.entries()) {
    const location = `requirements.txt line ${index + 1}`;
    const syntaxError = pinSyntaxError(raw, index);
    if (syntaxError) return `${location}: ${syntaxError}`;
    const line = raw.replace(/(?:^|[ \t])#.*$/, "");
    if (/^[ \t]*$/.test(line)) continue;
    const match = PIN.exec(line);
    const name = normalizedPythonPackageName(match?.[1]);
    const version = normalizedPythonVersion(match?.[2]);
    if (!name || !version) return `${location}: ${UNSUPPORTED_PIN}`;
    const previous = pins.get(name);
    if (previous && previous.version !== version) return `${location}: conflicting exact pins`;
    if (!previous) pins.set(name, { version, line: index + 1 });
  }
  return pins;
}
