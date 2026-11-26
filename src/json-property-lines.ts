type EntryPosition = {
  depth: 1 | 2;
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
  if (!/^[ \t\r\n]*\{/.test(source)) return undefined;
  try {
    JSON.parse(source);
  } catch {
    return undefined;
  }

  const requested = new Set(sections);
  const locations = new Map<string, Map<string, number>>();
  let active: Map<string, number> | undefined;
  for (const { depth, name, line, valueStart } of entryPositions(source)) {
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
  if (depth !== 1 && depth !== 2) return undefined;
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
