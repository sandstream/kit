/**
 * Test lines a branch made easier to pass, for `kit scope`'s test-oracle signal (kit-research
 * `smenos-vs-kit`; the owner approved it 2026-12-25). Six such changes in one commit gave no line:
 * the assertion was still there, only weaker.
 *
 * From the changed lines of a test file, by regex, for Python and JavaScript/TypeScript:
 *   - a line where only a number differs, in the easier direction: a wider tolerance, a lower
 *     minimum, a higher maximum, fewer decimals in `toBeCloseTo`;
 *   - an exact comparison of the same value turned approximate, or into "it is defined".
 * And from a test-runner config: a coverage minimum that went down.
 */

const NUMBER = String.raw`-?\d[\d_]*(?:\.\d+)?(?:e[+-]?\d+)?`;
const ANY_NUMBER = new RegExp(NUMBER, "gi");

/** One number in a line, and whether a lower or a higher value makes the check easier. */
const LIMITS: ReadonlyArray<{ at: RegExp; easier: "lower" | "higher" }> = [
  { at: /toBeCloseTo\([^,]+,\s*(\d+)\s*\)/, easier: "lower" },
  { at: /\bplaces\s*=\s*(\d+)/, easier: "lower" },
  {
    at: new RegExp(
      String.raw`(?:tol(?:erance)?|eps(?:ilon)?|\babs|\brel|\bdelta)\s*[=:]\s*(${NUMBER})`,
      "i",
    ),
    easier: "higher",
  },
  {
    at: new RegExp(String.raw`(?:(?<![=\-<>])>=?|toBeGreaterThan(?:OrEqual)?\()\s*(${NUMBER})`),
    easier: "lower",
  },
  {
    at: new RegExp(String.raw`(?:(?<![<])<=?|toBeLessThan(?:OrEqual)?\()\s*(${NUMBER})`),
    easier: "higher",
  },
];

const COVERAGE: (typeof LIMITS)[number] = {
  at: /\b(?:fail_under|branches|functions|lines|statements)["']?\s*[=:]\s*(\d+(?:\.\d+)?)/,
  easier: "lower",
};

/** A line that checks something, or names a tolerance: a number elsewhere says nothing. */
const CHECKS = /\bassert|\bexpect\(|\.should\b|(?:tol(?:erance)?|eps(?:ilon)?)\s*[=:]/i;
/** `assert not x > 3` and `.not.toBeLessThan(3)` turn the direction around. */
const NEGATED = /\bnot\b|\.not\./;

/**
 * What an exact comparison compares: `f()` in `assert f() == 2` and in `expect(f()).toBe(2)`. A form
 * without a capture ends at the call's opening bracket, and the call's first argument is compared.
 */
const EXACT = [
  /^\s*assert\s+(.+?)\s*==\s*(?!.*\bapprox\()/,
  /\bassertEqual\((?!.*\bapprox\()/,
  /\bexpect\((.+)\)\.(?:toBe|toEqual|toStrictEqual)\(/,
  /\bassert\.(?:strictEqual|equal|deepEqual|deepStrictEqual)\(/,
];
const VAGUE = [
  /^\s*assert\s+(.+?)\s*==\s*.*\bapprox\(/,
  /^\s*assert\s+(.+?)\s+is\s+not\s+None\b/,
  /\bassert(?:AlmostEqual|IsNotNone)\(/,
  /\bexpect\((.+)\)\.(?:toBeCloseTo|toBeDefined|toBeTruthy|not\.toBeNull|not\.toBeUndefined)\(/,
  /\bassert\.ok\(/,
];

/** The first argument that starts at `from`: `f(1, 2)` in `f(1, 2), 3)`. A comma in quotes is text. */
function firstArgument(line: string, from: number): string {
  let depth = 0;
  let quote = "";
  for (let i = from; i < line.length; i++) {
    const ch = line[i]!;
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = "";
    } else if ("\"'`".includes(ch)) quote = ch;
    else if ("([{".includes(ch)) depth++;
    else if (depth === 0 && ",)".includes(ch)) return line.slice(from, i);
    else if (")]}".includes(ch)) depth--;
  }
  return line.slice(from);
}

const subject = (forms: readonly RegExp[], line: string): string | undefined => {
  for (const form of forms) {
    const hit = form.exec(line);
    const compared = hit && (hit[1] ?? firstArgument(line, hit.index + hit[0].length)).trim();
    if (compared) return compared;
  }
  return undefined;
};

const blanked = (line: string): string => line.replace(ANY_NUMBER, "#").trim();

function easierNumber(before: string, after: string, limits: typeof LIMITS): boolean {
  return limits.some(({ at, easier }) => {
    const [a, b] = [before, after].map((l) => Number(at.exec(l)?.[1]?.replaceAll("_", "")));
    return easier === "lower" ? b! < a! : b! > a!;
  });
}

function loosens(before: string, after: string): boolean {
  if (blanked(before) === blanked(after))
    return CHECKS.test(after) && !NEGATED.test(after) && easierNumber(before, after, LIMITS);
  const exact = subject(EXACT, before);
  return exact !== undefined && !subject(EXACT, after) && subject(VAGUE, after) === exact;
}

/** Each added line paired with the removed line it replaced, when one of the two tests holds. */
function pairs(
  removed: readonly string[],
  added: readonly string[],
  easier: (before: string, after: string) => boolean,
): string[] {
  const left = [...removed];
  return added.flatMap((after) => {
    // A line that is still there unchanged elsewhere in the hunk was moved, not loosened.
    if (removed.includes(after)) return [];
    const at = left.findIndex((before) => !added.includes(before) && easier(before, after));
    if (at < 0) return [];
    const [before] = left.splice(at, 1);
    return [`${before!.trim()} → ${after.trim()}`];
  });
}

export const loosenedAssertions = (
  removed: readonly string[],
  added: readonly string[],
): string[] => pairs(removed, added, loosens);

export const loweredCoverage = (removed: readonly string[], added: readonly string[]): string[] =>
  pairs(
    removed,
    added,
    (before, after) =>
      blanked(before) === blanked(after) && easierNumber(before, after, [COVERAGE]),
  );
