type EntryPosition = {
  depth: number;
  name: string;
  line: number;
  valueStart: string | undefined;
};
const PROPERTY_VALUE = /[ \t\r\n]*:[ \t\r\n]*/y;

/** Locate direct properties or, on request, object entries of arrays at top-level keys. */
export function locateJsonPropertyLines(
  source: string,
  sections: readonly string[],
  { includeArrayObjects = false }: { includeArrayObjects?: boolean } = {},
): Map<string, Map<string, number>> | undefined {
  if (!isJsonObjectText(source)) return undefined;
  const requested = new Set(sections);
  const locations = new Map<string, Map<string, number>>();
  let active: Map<string, number> | undefined;
  for (const { depth, name, line, valueStart } of entryPositions(source)) {
    if (depth > 2) continue;
    if (depth === 2) {
      active?.set(name, line);
      continue;
    }
    active = undefined;
    if (!requested.has(name)) continue;
    if (valueStart === "{" || (includeArrayObjects && valueStart === "[")) {
      active = new Map();
      locations.set(name, active);
    } else {
      locations.delete(name);
    }
  }
  return locations;
}

function isJsonObjectText(source: string): boolean {
  if (!/^[ \t\r\n]*\{/.test(source)) return false;
  try {
    JSON.parse(source);
    return true;
  } catch {
    return false;
  }
}

/** Locate fields of an effective nested JSON object, honoring duplicate and escaped keys. */
export function locateJsonObjectPropertyLines(
  source: string,
  path: readonly string[],
): Map<string, number> | undefined {
  if (!isJsonObjectText(source)) return undefined;
  let matched = 0;
  let lines = path.length === 0 ? new Map<string, number>() : undefined;
  for (const { depth, name, line, valueStart } of entryPositions(source)) {
    if (depth === path.length + 1 && matched === path.length) {
      lines?.set(name, line);
      continue;
    }
    if (depth > matched + 1 || depth > path.length) continue;
    matched = depth - 1;
    if (name !== path[matched]) continue;
    lines = undefined;
    if (valueStart !== "{") continue;
    matched++;
    if (matched === path.length) lines = new Map();
  }
  return lines;
}

function stepSectionEntry(
  name: string,
  valueStart: string | undefined,
  requested: ReadonlySet<string>,
  lines: Map<string, Map<string, number>>,
): Map<string, number> | undefined {
  if (!requested.has(name)) return undefined;
  if (valueStart === "{") {
    const section = new Map<string, number>();
    lines.set(name, section);
    return section;
  }
  lines.delete(name);
  return undefined;
}

/** Locate a field in each effective object entry under the requested top-level objects. */
export function locateJsonObjectEntryFieldLines(
  source: string,
  sections: readonly string[],
  field: string,
): Map<string, Map<string, number>> | undefined {
  if (!isJsonObjectText(source)) return undefined;
  const requested = new Set(sections);
  const lines = new Map<string, Map<string, number>>();
  let section: Map<string, number> | undefined;
  let entry: string | undefined;
  for (const { depth, name, line, valueStart } of entryPositions(source)) {
    if (depth === 1) {
      section = stepSectionEntry(name, valueStart, requested, lines);
      entry = undefined;
    } else if (depth === 2 && section) {
      section.delete(name);
      entry = valueStart === "{" ? name : undefined;
    } else if (depth === 3 && section && entry !== undefined && name === field) {
      section.set(entry, line);
    }
  }
  return lines;
}

/** Walk validated JSON without recursing into nested containers. */
function* entryPositions(source: string): Generator<EntryPosition> {
  const tokens = /["{},[\]]|\r\n?|\n/g;
  let depth = 0;
  let line = 1;
  let arrayIndex: number | undefined;
  let match: RegExpExecArray | null;
  while ((match = tokens.exec(source)) !== null) {
    switch (match[0]) {
      case "{":
        if (depth === 2 && arrayIndex !== undefined) {
          yield { depth, name: String(arrayIndex), line, valueStart: "{" };
        }
        depth++;
        break;
      case "[":
        if (depth === 1) arrayIndex = 0;
        depth++;
        break;
      case "}":
      case "]":
        depth--;
        if (depth === 1) arrayIndex = undefined;
        break;
      case ",":
        if (depth === 2 && arrayIndex !== undefined) arrayIndex++;
        break;
      case '"': {
        const end = afterString(source, tokens.lastIndex);
        tokens.lastIndex = end;
        const position = propertyPosition(source, match.index, end, depth, line);
        if (position) yield position;
        break;
      }
      default:
        line++;
    }
  }
}

function propertyPosition(
  source: string,
  start: number,
  end: number,
  depth: number,
  line: number,
): EntryPosition | undefined {
  if (depth < 1) return undefined;
  PROPERTY_VALUE.lastIndex = end;
  if (!PROPERTY_VALUE.test(source)) return undefined;
  return {
    depth,
    name: JSON.parse(source.slice(start, end)),
    line,
    valueStart: source[PROPERTY_VALUE.lastIndex],
  };
}

function afterString(source: string, offset: number): number {
  while (source[offset] !== '"') {
    offset += source[offset] === "\\" ? 2 : 1;
  }
  return offset + 1;
}
