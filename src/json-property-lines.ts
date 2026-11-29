type PathSegment = string | number;
type EntryPosition = {
  depth: number;
  key: PathSegment;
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
  for (const { depth, key, line, valueStart } of entryPositions(source)) {
    if (depth > 2 || (typeof key === "number" && valueStart !== "{")) continue;
    const name = String(key);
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
  for (const { depth, key, line, valueStart } of entryPositions(source)) {
    if (typeof key !== "string") continue;
    if (depth === path.length + 1 && matched === path.length) {
      lines?.set(key, line);
      continue;
    }
    if (depth > matched + 1 || depth > path.length) continue;
    matched = depth - 1;
    if (key !== path[matched]) continue;
    lines = undefined;
    if (valueStart !== "{") continue;
    matched++;
    if (matched === path.length) lines = new Map();
  }
  return lines;
}

type RequestedPaths = Map<PathSegment, RequestedPaths>;
type PathPosition = { line: number; children?: PathPositions };
type PathPositions = Map<PathSegment, PathPosition>;
const MAX_PATH_SEGMENTS = 128;

/**
 * Locate effective terminal keys and array entries in request order.
 * Numbers select an object's opening brace, or a string's opening quote when enabled.
 * Strings select object keys.
 */
export function locateJsonPathLines(
  source: string,
  paths: readonly (readonly PathSegment[])[],
  { includeArrayStrings = false }: { includeArrayStrings?: boolean } = {},
): (number | undefined)[] | undefined {
  if (!isJsonObjectText(source)) return undefined;
  const positions = matchingPathPositions(source, requestedPathTree(paths), includeArrayStrings);
  return paths.map((path) => lineAtPath(positions, path));
}

function requestedPathTree(paths: readonly (readonly PathSegment[])[]): RequestedPaths {
  const root: RequestedPaths = new Map();
  for (const path of paths) {
    if (path.length > MAX_PATH_SEGMENTS) continue;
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

function matchingPathPositions(
  source: string,
  requested: RequestedPaths,
  includeArrayStrings: boolean,
): PathPositions {
  const positions: PathPositions = new Map();
  const active = [{ requested, positions, array: false }];
  for (const { depth, key, line, valueStart } of entryPositions(source, includeArrayStrings)) {
    if (active.length > depth) active.length = depth;
    // An array-valued element ends the previous scope but has no selectable position.
    if (typeof key === "number" && valueStart === "[") continue;
    const parent = active[depth - 1];
    if (!parent || parent.array !== (typeof key === "number")) continue;
    const child = parent.requested.get(key);
    if (!child) continue;

    // Replace the entire prior occurrence, including its descendants.
    const position: PathPosition = { line };
    parent.positions.set(key, position);
    if (child.size === 0 || (valueStart !== "{" && valueStart !== "[")) continue;
    const children: PathPositions = new Map();
    position.children = children;
    active.push({ requested: child, positions: children, array: valueStart === "[" });
  }
  return positions;
}

function lineAtPath(root: PathPositions, path: readonly PathSegment[]): number | undefined {
  if (path.length > MAX_PATH_SEGMENTS) return undefined;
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
function* entryPositions(source: string, includeArrayStrings = false): Generator<EntryPosition> {
  const tokens = /["{},[\]]|\r\n?|\n/g;
  let depth = 0;
  let line = 1;
  const arrayIndexes = new Map<number, number>();
  let match: RegExpExecArray | null;
  while ((match = tokens.exec(source)) !== null) {
    switch (match[0]) {
      case "{":
      case "[": {
        const valueStart = match[0];
        const index = arrayIndexes.get(depth);
        if (index !== undefined) yield { depth, key: index, line, valueStart };
        depth++;
        if (valueStart === "[") arrayIndexes.set(depth, 0);
        break;
      }
      case "]":
        arrayIndexes.delete(depth);
        depth--;
        break;
      case "}":
        depth--;
        break;
      case ",": {
        const index = arrayIndexes.get(depth);
        if (index !== undefined) arrayIndexes.set(depth, index + 1);
        break;
      }
      case '"': {
        const end = afterString(source, tokens.lastIndex);
        tokens.lastIndex = end;
        const index = arrayIndexes.get(depth);
        const position =
          includeArrayStrings && index !== undefined
            ? { depth, key: index, line, valueStart: '"' }
            : propertyPosition(source, match.index, end, depth, line);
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
    key: JSON.parse(source.slice(start, end)),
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
