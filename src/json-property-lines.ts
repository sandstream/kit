type PropertyPosition = {
  depth: 1 | 2;
  name: string;
  line: number;
  objectValue: boolean;
};

/** Locate direct properties in the active objects at the requested top-level keys. */
export function locateJsonPropertyLines(
  source: string,
  sections: readonly string[],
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
  for (const { depth, name, line, objectValue } of propertyPositions(source)) {
    if (depth === 2) {
      active?.set(name, line);
      continue;
    }
    active = undefined;
    if (!requested.has(name)) continue;
    if (objectValue) {
      active = new Map();
      locations.set(name, active);
    } else {
      locations.delete(name);
    }
  }
  return locations;
}

/** Walk validated JSON without recursing into nested containers. */
function* propertyPositions(source: string): Generator<PropertyPosition> {
  const tokens = /["{}[\]]|\r\n?|\n/g;
  const propertyValue = /[ \t\r\n]*:[ \t\r\n]*/y;
  let depth = 0;
  let line = 1;
  let match: RegExpExecArray | null;
  while ((match = tokens.exec(source)) !== null) {
    switch (match[0]) {
      case "{":
      case "[":
        depth++;
        break;
      case "}":
      case "]":
        depth--;
        break;
      case '"': {
        const end = afterString(source, tokens.lastIndex);
        tokens.lastIndex = end;
        if (depth !== 1 && depth !== 2) break;
        propertyValue.lastIndex = end;
        if (propertyValue.test(source)) {
          yield {
            depth,
            name: JSON.parse(source.slice(match.index, end)),
            line,
            objectValue: source[propertyValue.lastIndex] === "{",
          };
        }
        break;
      }
      default:
        line++;
    }
  }
}

function afterString(source: string, offset: number): number {
  while (source[offset] !== '"') {
    offset += source[offset] === "\\" ? 2 : 1;
  }
  return offset + 1;
}
