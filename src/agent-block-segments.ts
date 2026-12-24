/**
 * Where kit's block is in a rules file, also after somebody cleaned the file up.
 *
 * Vendors now tell people to go through `CLAUDE.md`, `AGENTS.md` and their skills when a new model
 * arrives, and an agent does the edit (kit-research `model-upgrade-audits-vs-kit`). Such an edit can
 * drop or reword a marker: it is an HTML comment, which Claude Code does not even load. kit looked for
 * the two exact marker texts, so a lost end marker made the next run append a second block, and the run
 * after that replaced everything from the first marker to the last, the person's own text included.
 *
 * The rule here: **kit removes only its markers and lines it knows it wrote.** A segment is
 *   - from a begin marker to the next end marker, when no other begin marker is between them;
 *   - or, when a marker is lost, the run of known kit lines beside the marker that is left, or below a
 *     `## kit` heading that is followed by kit's own first sentence.
 * Every other line stays where it is. Pure.
 */
const BEGIN = /^<!--\s*BEGIN kit(?! user rules)(?:\s[^>]*)?-->$/;
const END = /^<!--\s*END kit\s*-->$/;

/** Block lines that kit wrote in an earlier version and does not write now. */
const FORMER_LINES = [
  "- Secrets: `kit secrets` (vault-backed); placeholders go in `.env.example`, never plaintext in `.env*`.",
  "- Secrets: `kit secrets` (vault-backed); placeholders go in `.env.example`.",
];

/** A part of the file that is kit's, as line numbers; `to` is exclusive. */
interface Segment {
  from: number;
  to: number;
}

interface Text {
  lines: string[];
  known: ReadonlySet<string>;
}

/** The last line of the run of known lines that starts at `from`, blank lines inside it included. */
function runEnd({ lines, known }: Text, from: number): number {
  let end = from;
  for (let i = from; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === "") continue;
    if (!known.has(line)) break;
    end = i + 1;
  }
  return end;
}

/** The end marker that closes the begin marker at `from`, or -1 when another block starts first. */
function closingMarker(lines: readonly string[], from: number): number {
  for (let i = from + 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (END.test(line)) return i;
    if (BEGIN.test(line)) return -1;
  }
  return -1;
}

/** `to`, moved past an end marker that is the next line with text. */
function pastEndMarker(lines: readonly string[], to: number): number {
  let i = to;
  while (i < lines.length && lines[i].trim() === "") i++;
  return i < lines.length && END.test(lines[i].trim()) ? i + 1 : to;
}

/** True for a `## kit` heading whose next line with text is the first sentence kit writes. */
function startsUnmarked({ lines }: Text, at: number, intro: string): boolean {
  if (lines[at].trim() !== "## kit") return false;
  const next = lines.slice(at + 1).find((line) => line.trim() !== "");
  return next?.trim() === intro;
}

function segmentAt(text: Text, at: number, intro: string): Segment | null {
  const line = text.lines[at].trim();
  if (BEGIN.test(line)) {
    const close = closingMarker(text.lines, at);
    return { from: at, to: close === -1 ? runEnd(text, at + 1) : close + 1 };
  }
  if (END.test(line)) return { from: at, to: at + 1 };
  if (!startsUnmarked(text, at, intro)) return null;
  return { from: at, to: pastEndMarker(text.lines, runEnd(text, at)) };
}

function segments(text: Text, intro: string): Segment[] {
  const found: Segment[] = [];
  for (let i = 0; i < text.lines.length;) {
    const segment = segmentAt(text, i, intro);
    if (segment) found.push(segment);
    i = segment ? segment.to : i + 1;
  }
  return found;
}

/** `content` split into lines that keep their line ends, and the kit lines of `bodies`. */
function read(content: string, bodies: readonly string[]): { text: Text; found: Segment[] } {
  const own = bodies.flatMap((body) => body.split("\n").map((line) => line.trim()));
  const known = new Set([...own, ...FORMER_LINES].filter((line) => line !== ""));
  const text = { lines: content.split(/(?<=\n)/), known };
  const intro = own.find((line) => line !== "" && line !== "## kit") ?? "";
  return { text, found: segments(text, intro) };
}

/** Does `content` hold a kit block, whole or damaged? */
export function hasBlock(content: string, bodies: readonly string[]): boolean {
  return read(content, bodies).found.length > 0;
}

/** `content` with everything kit wrote taken out. */
export function withoutBlock(content: string, bodies: readonly string[]): string {
  const { text, found } = read(content, bodies);
  return text.lines.filter((_, i) => !found.some((s) => i >= s.from && i < s.to)).join("");
}

/**
 * `content` with one `block` where the first kit segment was and the other segments removed, or null
 * when it holds none.
 */
export function replaceBlock(
  content: string,
  block: string,
  bodies: readonly string[],
): string | null {
  const { text, found } = read(content, bodies);
  if (found.length === 0) return null;
  const [first, ...rest] = found;
  const lineEnd = /\r?\n$/.exec(text.lines[first.to - 1])?.[0] ?? "";
  // A block that lost its last blank line would run into the text below it.
  const follows = text.lines[first.to]?.trim() ? lineEnd : "";
  const kept = (from: number, to: number) =>
    text.lines
      .slice(from, to)
      .filter((_, i) => !rest.some((s) => from + i >= s.from && from + i < s.to))
      .join("");
  const damaged = !BEGIN.test(text.lines[first.from].trim());
  const gap = damaged || closingMarker(text.lines, first.from) === -1 ? follows : "";
  return kept(0, first.from) + block + lineEnd + gap + kept(first.to, text.lines.length);
}
