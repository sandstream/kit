import type { ScannerGap } from "./check-scanner-evidence.js";
import type { OsvVersionedLockInventory } from "./scan-osv-project-lock-observation.js";

const MAX_LOCK_BYTES = 8 * 1024 * 1024;
// The pinned extractor uses Go's default line scanner. Reserve room for CRLF.
const MAX_LINE_BYTES = 64 * 1024 - 2;
const SECTIONS = ["GEM", "PLATFORMS", "DEPENDENCIES", "CHECKSUMS", "RUBY VERSION", "BUNDLED WITH"];
const GEM_NAME = String.raw`[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,213}`;
const VERSION = String.raw`[0-9]+(?:\.[0-9a-zA-Z]+)*`;
const PLATFORM = String.raw`(?:ruby|java|[a-zA-Z0-9_]+(?:-[a-zA-Z0-9_.]+)+)`;
// OSV reports the version before the platform suffix. Keep the suffix for ambiguity checks.
const SPEC_VERSION = String.raw`(${VERSION})(?:-(${PLATFORM}))?`;
const SPEC = new RegExp(String.raw`^    (${GEM_NAME}) \(${SPEC_VERSION}\)$`, "u");
const CHECKSUM = String.raw`[a-zA-Z0-9_-]+=[a-zA-Z0-9_+/=-]+`;
const CHECKSUM_ROW = new RegExp(
  String.raw`^  (${GEM_NAME}) \(${SPEC_VERSION}\)(?: ${CHECKSUM}(?:,${CHECKSUM})*)?$`,
  "u",
);
const REQUIREMENT = String.raw`(?:!=|>=|<=|~>|=|>|<) ${VERSION}`;
const DEPENDENCY = String.raw`(${GEM_NAME})(?: \(${REQUIREMENT}(?:, ${REQUIREMENT})*\))?`;
const ROOT_DEPENDENCY = new RegExp(String.raw`^  ${DEPENDENCY}!?$`, "u");
const SPEC_DEPENDENCY = new RegExp(String.raw`^      ${DEPENDENCY}$`, "u");
const PLATFORM_ROW = new RegExp(String.raw`^  ${PLATFORM}$`, "u");
const BUNDLER_ROW = new RegExp(String.raw`^ {2,3}${VERSION}$`, "u");

const malformed: ScannerGap = { status: "malformed", reason: "invalid Bundler lockfile inventory" };
const unsupported: ScannerGap = {
  status: "unsupported",
  reason: "Bundler lockfile uses an unsupported source, section or platform variant",
};
const incomplete: ScannerGap = {
  status: "partial",
  reason: "Bundler dependency names do not all have locked specs",
};
const oversized: ScannerGap = {
  status: "partial",
  reason: "Bundler lockfile exceeds the bounded inventory reader limits",
};

function readSections(bytes: Buffer): Map<string, string[]> | ScannerGap {
  if (bytes.byteLength > MAX_LOCK_BYTES) return oversized;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return malformed;
  }

  const sections = new Map<string, string[]>();
  let body: string[] | undefined;
  let order = -1;
  for (const line of text.split(/\r?\n/u)) {
    if (!line) continue;
    if (Buffer.byteLength(line) > MAX_LINE_BYTES) return oversized;
    if (/[\p{Cc}\p{Cf}]/u.test(line)) return malformed;
    if (line.startsWith(" ")) {
      if (!body) return malformed;
      body.push(line);
      continue;
    }
    if (!/^[A-Z]+(?: [A-Z]+)*$/u.test(line)) return malformed;
    const index = SECTIONS.indexOf(line);
    if (index < 0 || (line === "GEM" && sections.has(line))) return unsupported;
    if (index <= order) return malformed;
    order = index;
    body = [];
    sections.set(line, body);
  }
  return sections;
}

type LockedSpec = { name: string; version: string; platform?: string };

function specSlot(name: string, platform = "ruby"): string {
  return JSON.stringify([name, platform]);
}

function readPublicSpecs(
  gem: string[],
  platforms: ReadonlySet<string>,
): { specs: Map<string, LockedSpec>; references: Set<string> } | ScannerGap {
  const marker = gem.indexOf("  specs:");
  if (marker < 0) return malformed;
  if (marker !== 1 || !/^ {2}remote: https:\/\/rubygems\.org\/?$/u.test(gem[0])) return unsupported;

  const specs = new Map<string, LockedSpec>();
  const references = new Set<string>();
  let dependencies: Set<string> | undefined;
  for (const line of gem.slice(marker + 1)) {
    const spec = SPEC.exec(line);
    if (spec) {
      const [, name, version, platform] = spec;
      if (platform && !platforms.has(platform)) return unsupported;
      const slot = specSlot(name, platform);
      const previous = specs.get(slot);
      if (previous) return previous.version === version ? malformed : unsupported;
      specs.set(slot, { name, version, platform });
      dependencies = new Set();
      continue;
    }
    const dependency = SPEC_DEPENDENCY.exec(line)?.[1];
    if (!dependency || !dependencies || dependencies.has(dependency)) return malformed;
    dependencies.add(dependency);
    references.add(dependency);
  }
  return { specs, references };
}

function validChecksums(lines: string[], specs: ReadonlyMap<string, LockedSpec>): boolean {
  const seen = new Set<string>();
  for (const line of lines) {
    const row = CHECKSUM_ROW.exec(line);
    if (!row) return false;
    const [, name, version, platform] = row;
    const slot = specSlot(name, platform);
    const spec = specs.get(slot);
    if (seen.has(slot)) return false;
    // The generator omits the Bundler runtime's own spec but may include its checksum.
    if (name !== "bundler" && (!spec || spec.version !== version || spec.platform !== platform))
      return false;
    seen.add(slot);
  }
  return true;
}

function readFooter(
  sections: Map<string, string[]>,
): { platforms: Set<string>; dependencies: string[] } | undefined {
  const platforms = sections.get("PLATFORMS");
  const dependencies = sections.get("DEPENDENCIES");
  const bundler = sections.get("BUNDLED WITH");
  if (!platforms?.length || !dependencies || bundler?.length !== 1) return undefined;
  if (
    !BUNDLER_ROW.test(bundler[0]) ||
    !platforms.every((line) => PLATFORM_ROW.test(line)) ||
    new Set(platforms).size !== platforms.length
  )
    return undefined;
  const ruby = sections.get("RUBY VERSION");
  if (ruby && (ruby.length !== 1 || !/^ {2,3}\S.*$/u.test(ruby[0]))) return undefined;
  return { platforms: new Set(platforms.map((line) => line.slice(2))), dependencies };
}

function dependencyGap(
  dependencies: string[],
  specs: ReadonlyMap<string, LockedSpec>,
  references: ReadonlySet<string>,
): ScannerGap | undefined {
  const rootNames = new Set<string>();
  for (const line of dependencies) {
    const name = ROOT_DEPENDENCY.exec(line)?.[1];
    if (!name || rootNames.has(name)) return malformed;
    rootNames.add(name);
  }
  const names = new Set([...specs.values()].map(({ name }) => name));
  for (const name of [...rootNames, ...references]) {
    // Bundler records its own version separately and deliberately omits its spec.
    if (name !== "bundler" && !names.has(name)) return incomplete;
  }
  return undefined;
}

/** Verify the supported public RubyGems inventory and retain the pinned extractor's versions. */
export function readOsvGemLockInventory(bytes: Buffer): OsvVersionedLockInventory {
  const sections = readSections(bytes);
  if (!(sections instanceof Map)) return sections;
  const gem = sections.get("GEM");
  const footer = readFooter(sections);
  if (!gem || !footer) return malformed;

  const inventory = readPublicSpecs(gem, footer.platforms);
  if ("status" in inventory) return inventory;
  const { specs, references } = inventory;
  const gap = dependencyGap(footer.dependencies, specs, references);
  if (gap) return gap;
  const checksums = sections.get("CHECKSUMS");
  if (checksums && !validChecksums(checksums, specs)) return malformed;
  // OSV deduplicates identical name/version tuples from different platforms.
  const versions = new Map<string, { name: string; version: string }>();
  for (const { name, version } of specs.values())
    versions.set(JSON.stringify([name, version]), { name, version });
  return [...versions.values()];
}
