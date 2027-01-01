/**
 * Opening tags in JSX, Astro and Vue source, read whole, for the static a11y scan.
 *
 * The scan used to test one line at a time with `[^>]*`. A tag broken over several lines, which is
 * how Prettier writes any long one, was never seen. A tag with an arrow function was cut at the `>`
 * of `=>`, so an attribute after it was reported as missing. This reads from `<name` to the `>` that
 * closes the tag, past quoted values and `{…}` expressions. A scanner, not a parser.
 */

export interface OpenTag {
  name: string;
  /** Index of `<` in the source. */
  start: number;
  /** Index just after the closing `>`. */
  end: number;
  /** The attributes as written. */
  attributes: string;
  selfClosing: boolean;
}

const QUOTES = new Set(['"', "'", "`"]);

/** The index of the `>` that closes a tag whose attributes begin at `from`, or -1. */
function closingBracket(source: string, from: number): number {
  let depth = 0;
  for (let i = from; i < source.length; i++) {
    const c = source[i]!;
    if (QUOTES.has(c)) {
      i = source.indexOf(c, i + 1);
      if (i < 0) return -1;
    } else if (c === "{") depth++;
    else if (c === "}") depth--;
    else if (c === ">" && depth <= 0) return i;
  }
  return -1;
}

/** Every opening tag with one of `names`, in source order. */
export function openTags(source: string, names: readonly string[]): OpenTag[] {
  const tags: OpenTag[] = [];
  for (const match of source.matchAll(new RegExp(`<(${names.join("|")})(?=[\\s/>])`, "g"))) {
    const from = match.index + match[0].length;
    let close = closingBracket(source, from);
    // An unbalanced quote or brace: end at the first `>`, so the tag is still looked at.
    if (close < 0) close = source.indexOf(">", from);
    if (close < 0) continue;
    const attributes = source.slice(from, close);
    tags.push({
      name: match[1]!,
      start: match.index,
      end: close + 1,
      attributes: attributes.replace(/\/\s*$/, ""),
      selfClosing: /\/\s*$/.test(attributes),
    });
  }
  return tags;
}

/** The attributes with every quoted value and `{…}` expression emptied, so only names are left. */
function withoutValues(attributes: string): string {
  let out = "";
  let depth = 0;
  for (let i = 0; i < attributes.length; i++) {
    const c = attributes[i]!;
    if (QUOTES.has(c)) {
      const end = attributes.indexOf(c, i + 1);
      if (end < 0) break;
      i = end;
    } else if (c === "{") depth++;
    else if (c === "}") depth = Math.max(0, depth - 1);
    else if (depth === 0) out += c;
  }
  return out;
}

/** Whether the tag sets `name`: `alt=`, Vue's `:alt=` and `v-bind:alt=`, or Astro's `{alt}`. */
export function hasAttribute(tag: OpenTag, name: string): boolean {
  if (new RegExp(`(?:^|[\\s:])${name}\\s*=`).test(withoutValues(tag.attributes))) return true;
  return new RegExp(`(?:^|\\s)\\{\\s*${name}\\s*\\}`).test(tag.attributes);
}

/** The value of `name` as written, `"email"` or `{fieldId}` without its marks; null when absent. */
export function attributeText(tag: OpenTag, name: string): string | null {
  const value = new RegExp(`(?:^|[\\s:])${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|\\{([^{}]*)\\})`);
  const found = value.exec(tag.attributes);
  return found ? (found[1] ?? found[2] ?? found[3] ?? "").trim() : null;
}

/** Whether attributes come from elsewhere (`{...props}`, `v-bind="attrs"`), so none can be ruled out. */
export function hasSpread(tag: OpenTag): boolean {
  return /\{\s*\.\.\.|(?:^|\s)v-bind\s*=/.test(tag.attributes);
}
