/**
 * Command-line argument helpers shared by the gate checks: options before `--`, positionals, git's
 * long-option prefixes and short-option clusters.
 */

/** Arguments before `--`. */
export function options(args: string[]): string[] {
  const end = args.indexOf("--");
  return end < 0 ? args : args.slice(0, end);
}

/** Non-option arguments; everything after `--` is one. */
export function positionals(args: string[]): string[] {
  const end = args.indexOf("--");
  const before = (end < 0 ? args : args.slice(0, end)).filter((a) => !a.startsWith("-"));
  return end < 0 ? before : [...before, ...args.slice(end + 1)];
}

/** A long option or a prefix of it that git would accept (`--forc`), with or without `=value`. */
export function isLong(token: string, name: string, min: number): boolean {
  const key = token.split("=")[0]!;
  return key.length >= min && name.startsWith(key);
}

/** A short-option cluster (`-fdx`) holding one of `letters` before any letter that takes a value. */
export function clusterHas(token: string, letters: string, valueLetters = ""): boolean {
  if (!/^-[A-Za-z0-9]+$/.test(token)) return false;
  for (const letter of token.slice(1)) {
    if (letters.includes(letter)) return true;
    if (valueLetters.includes(letter)) return false;
  }
  return false;
}
