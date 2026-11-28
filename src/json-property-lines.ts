type EntryPosition = {
  depth: number;
  name: string;
  line: number;
  valueStart: string | undefined;
  arrayElement?: true;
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

type RequestedPaths = Map<string, RequestedPaths>;
type PathPosition = { line: number; children?: PathPositions };
type PathPositions = Map<string, PathPosition>;
const MAX_PATH_KEYS = 128;

/** Locate effective terminal keys in request order after one position scan. */
export function locateJsonPathLines(
  source: string,
  paths: readonly (readonly string[])[],
): (number | undefined)[] | undefined {
  if (!isJsonObjectText(source)) return undefined;
  const positions = matchingPathPositions(source, requestedPathTree(paths));
  return paths.map((path) => lineAtPath(positions, path));
}

function requestedPathTree(paths: readonly (readonly string[])[]): RequestedPaths {
  const root: RequestedPaths = new Map();
  for (const path of paths) {
    if (path.length > MAX_PATH_KEYS) continue;
    let current = root;
    for (const key of path) {
      let child = current.get(key);
      if (!child) {
        child = new Map();
        current.set(key, child);
      }
      current = child;
    }
  }
  return root;
}

function matchingPathPositions(source: string, requested: RequestedPaths): PathPositions {
  const positions: PathPositions = new Map();
  const active = [{ requested, positions }];
  for (const { depth, name, line, valueStart, arrayElement } of entryPositions(source)) {
    if (active.length > depth) active.length = depth;
    if (arrayElement) continue;
    const parent = active[depth - 1];
    const child = parent?.requested.get(name);
    if (!parent || !child) continue;

    // Replace the entire prior occurrence, including its descendants.
    const children: PathPositions | undefined =
      valueStart === "{" && child.size > 0 ? new Map() : undefined;
    parent.positions.set(name, { line, children });
    if (children) active.push({ requested: child, positions: children });
  }
  return positions;
}

function lineAtPath(root: PathPositions, path: readonly string[]): number | undefined {
  if (path.length > MAX_PATH_KEYS) return undefined;
  let positions: PathPositions | undefined = root;
  let line: number | undefined;
  for (const key of path) {
    const position: PathPosition | undefined = positions?.get(key);
    if (!position) return undefined;
    line = position.line;
    positions = position.children;
  }
  return line;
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
          yield { depth, name: String(arrayIndex), line, valueStart: "{", arrayElement: true };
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
