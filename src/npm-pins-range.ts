type Version = [major: number, minor: number, patch: number];
type PartialVersion = { version: Version; depth: number };

const MAX_SPEC_LENGTH = 256;
const NUMERIC = /^(?:0|[1-9][0-9]*)$/;
const WILDCARD = /^[xX*]$/;
const COMPARATOR = /^(>=|<=|>|<|=|\^|~)(.*)$/;

function parsePartialVersion(token: string): PartialVersion | undefined {
  const fields = token.replace(/^v/, "").split(".");
  if (fields.length > 3) return undefined;
  const version: Version = [0, 0, 0];
  let depth = 0;
  let wildcard = false;
  for (const field of fields) {
    if (WILDCARD.test(field)) {
      wildcard = true;
      continue;
    }
    if (wildcard || !NUMERIC.test(field)) return undefined;
    const value = Number(field);
    if (!Number.isSafeInteger(value)) return undefined;
    version[depth++] = value;
  }
  return { version, depth };
}

function compare(left: Version, right: Version, depth: number): number {
  for (let i = 0; i < depth; i++) {
    const difference = left[i] - right[i];
    if (difference !== 0) return difference;
  }
  return 0;
}

// The upper caret bound holds the first nonzero component fixed. If the range omits the
// remaining components, it holds the prefix fixed even when all its components are zero.
function caretDepth({ version, depth }: PartialVersion): number {
  if (depth === 1 || version[0] !== 0) return 1;
  if (depth === 2 || version[1] !== 0) return 2;
  return 3;
}

function withinPrefix(actual: Version, bound: PartialVersion, depth: number): boolean {
  return compare(actual, bound.version, 3) >= 0 && compare(actual, bound.version, depth) === 0;
}

function matchesComparator(actual: Version, operator: string, bound: PartialVersion): boolean {
  if (bound.depth === 0) return operator !== ">" && operator !== "<";
  const order = compare(actual, bound.version, bound.depth);
  switch (operator) {
    case ">":
      return order > 0;
    case ">=":
      return order >= 0;
    case "<":
      return order < 0;
    case "<=":
      return order <= 0;
    case "^":
      return withinPrefix(actual, bound, caretDepth(bound));
    case "~":
      return withinPrefix(actual, bound, Math.min(2, bound.depth));
    default:
      return order === 0;
  }
}

function matchesHyphen(actual: Version, from: string, until: string): boolean | undefined {
  const lower = parsePartialVersion(from);
  const upper = parsePartialVersion(until);
  if (!lower || !upper) return undefined;
  return compare(actual, lower.version, 3) >= 0 && compare(actual, upper.version, upper.depth) <= 0;
}

function matchesAlternative(actual: Version, text: string): boolean | undefined {
  const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(text);
  if (hyphen) return matchesHyphen(actual, hyphen[1], hyphen[2]);

  const tokens = text.split(/\s+/);
  let matched = true;
  for (let i = 0; i < tokens.length; i++) {
    const comparator = COMPARATOR.exec(tokens[i]);
    const operator = comparator?.[1] ?? "";
    const operand = comparator ? comparator[2] || tokens[++i] : tokens[i];
    const bound = parsePartialVersion(operand ?? "");
    if (!bound) return undefined;
    if (!matchesComparator(actual, operator, bound)) matched = false;
  }
  return matched;
}

/** Check a stable recorded version against a bounded subset of npm range syntax. */
export function recordedNpmVersionMatches(spec: string, version: string): boolean {
  if (spec.length > MAX_SPEC_LENGTH || version.length > MAX_SPEC_LENGTH) return false;
  const actual = parsePartialVersion(version);
  if (!actual || actual.depth !== 3 || actual.version.join(".") !== version) return false;

  let matched = false;
  for (const alternative of spec.split("||")) {
    const result = matchesAlternative(actual.version, alternative.trim());
    if (result === undefined) return false;
    if (result) matched = true;
  }
  return matched;
}
