import type { ScannerGap } from "./check-scanner-evidence.js";
import type { OsvVersionedLockInventory } from "./scan-osv-project-lock-observation.js";

type PubValue = string | boolean | null | PubMap;
type PubMap = Map<string, PubValue>;

const MAX_LOCK_BYTES = 8 * 1024 * 1024;
const PACKAGE_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const VERSION = /^\d+\.\d+\.\d+(?:-[\da-z-]+(?:\.[\da-z-]+)*)?(?:\+[\da-z-]+(?:\.[\da-z-]+)*)?$/i;
const PUBLIC_HOST = /^https:\/\/(?:pub\.dev|pub\.dartlang\.org)\/?$/;
const DEPENDENCY_TYPES = new Set<PubValue | undefined>([
  undefined,
  "direct main",
  "direct dev",
  "direct overridden",
  "transitive",
]);
const ROOT_FIELDS = new Set(["packages", "sdk", "sdks"]);
const PACKAGE_FIELDS = new Set(["dependency", "description", "source", "version"]);
const HOSTED_FIELDS = new Set(["name", "sha256", "url"]);
const MAPPING_LINE = /^( *)([A-Za-z_][\w-]*|"[A-Za-z_][\w-]*"|'[A-Za-z_][\w-]*'):(?: +(.*))?$/;
const SCALAR =
  /^(\{ *\}|"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|https?:\/\/[\w./:-]+|[\w.+/-]+|~)(?: +#.*)?$/;
const NON_PRINTABLE = /[\p{Cc}\u2028\u2029\uFEFF]/u;
const YAML_BOOLEAN = /^(?:false|true)$/i;
const YAML_NULL = /^(?:null|~)$/i;

const malformed: ScannerGap = { status: "malformed", reason: "invalid Dart package inventory" };
const unsupported: ScannerGap = {
  status: "unsupported",
  reason: "a locked Dart package has no supported version or hosted origin",
};

function scalar(text: string): PubValue | undefined {
  const token = SCALAR.exec(text)?.[1];
  if (token === undefined) return undefined;
  if (token[0] === "{") return new Map();
  if (token[0] === '"') return JSON.parse(token) as string;
  if (token[0] === "'") return token.slice(1, -1).replaceAll("''", "'");
  if (YAML_BOOLEAN.test(token)) return token.toLowerCase() === "true";
  if (YAML_NULL.test(token)) return null;
  if ((/^[+-]?\d/.test(token) && !VERSION.test(token)) || token === "-") return undefined;
  return token;
}

function mappingEntry(line: string): [string, string, string] | undefined {
  const match = MAPPING_LINE.exec(line);
  if (!match) return undefined;
  const [, indent, key, value = ""] = match;
  if (YAML_BOOLEAN.test(key) || YAML_NULL.test(key)) return undefined;
  const name = key[0] === '"' || key[0] === "'" ? key.slice(1, -1) : key;
  return [indent, name, value];
}

// Dart's writer emits block maps with two-space indentation and single-line values.
// Read that subset completely so YAML merge keys or another document cannot hide rows.
function lockMapping(text: string): PubMap | undefined {
  const root: PubMap = new Map();
  const parents = [root];
  let needsChild = false;
  for (const rawLine of text.split(/\r?\n/)) {
    if (NON_PRINTABLE.test(rawLine)) return undefined;
    const line = rawLine.replace(/ +$/, "");
    if (/^ *(?:#.*)?$/.test(line)) continue;
    const entry = mappingEntry(line);
    if (!entry) return undefined;
    const [indent, name, textValue] = entry;
    const depth = indent.length / 2;
    const parent = parents[depth];
    if (!parent || parent.has(name) || (needsChild && depth !== parents.length - 1))
      return undefined;
    parents.length = depth + 1;
    needsChild = textValue === "" || textValue.startsWith("#");
    if (needsChild) {
      if (depth === 3) return undefined;
      const child: PubMap = new Map();
      parent.set(name, child);
      parents.push(child);
    } else {
      const value = scalar(textValue);
      if (value === undefined) return undefined;
      parent.set(name, value);
    }
  }
  return needsChild ? undefined : root;
}

function scalarText(value: PubValue | undefined): value is string {
  return typeof value === "string" && value.trim() !== "" && !NON_PRINTABLE.test(value);
}

function hasOnlyKeys(map: PubMap, keys: ReadonlySet<string>): boolean {
  return [...map.keys()].every((key) => keys.has(key));
}

function validSdkMetadata(document: PubMap): boolean {
  const sdk = document.get("sdk");
  const sdks = document.get("sdks");
  return (
    (sdk === undefined || scalarText(sdk)) &&
    (sdks === undefined || (sdks instanceof Map && [...sdks.values()].every(scalarText)))
  );
}

function hostedOrigin(name: string, description: PubValue): ScannerGap | undefined {
  // Legacy scalar descriptions depend on the active PUB_HOSTED_URL.
  if (typeof description === "string") return description === name ? unsupported : malformed;
  if (!(description instanceof Map) || !hasOnlyKeys(description, HOSTED_FIELDS)) return malformed;
  const url = description.get("url");
  if (description.get("name") !== name || !scalarText(url)) return malformed;
  const hash = description.get("sha256");
  if (hash != null && (typeof hash !== "string" || !/^[0-9a-f]{64}$/i.test(hash))) return malformed;
  return PUBLIC_HOST.test(url) ? undefined : unsupported;
}

function lockedPackage(
  name: string,
  row: PubValue,
): { name: string; version: string } | ScannerGap {
  if (!PACKAGE_NAME.test(name) || !(row instanceof Map) || !hasOnlyKeys(row, PACKAGE_FIELDS))
    return malformed;
  const version = row.get("version");
  const source = row.get("source");
  const description = row.get("description");
  if (!scalarText(version) || !scalarText(source)) return malformed;
  if (typeof description !== "string" && !(description instanceof Map)) return malformed;
  if (!DEPENDENCY_TYPES.has(row.get("dependency"))) return malformed;
  if (name.length > 256 || version.length > 256 || !VERSION.test(version) || source !== "hosted")
    return unsupported;
  const originGap = hostedOrigin(name, description);
  return originGap ?? { name, version };
}

export function readOsvPubLockInventory(bytes: Buffer): OsvVersionedLockInventory {
  if (bytes.length > MAX_LOCK_BYTES) return malformed;
  try {
    const document = lockMapping(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    const packages = document?.get("packages");
    if (!document || !(packages instanceof Map) || !hasOnlyKeys(document, ROOT_FIELDS))
      return malformed;
    if (!validSdkMetadata(document)) return malformed;
    const inventory = [];
    for (const [name, row] of packages) {
      const locked = lockedPackage(name, row);
      if ("status" in locked) return locked;
      inventory.push(locked);
    }
    return inventory;
  } catch {
    return malformed;
  }
}
