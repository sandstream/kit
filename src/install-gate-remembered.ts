/** Answers kept for texts that the gate's readers ask about again and again. Pure. */

/** Text kept by `remembered`, in characters, before it starts over. */
const MAX_REMEMBERED = 4_000_000;

/**
 * `split`, answering the same text from memory: each of the gate's readers splits the same command
 * or script again. Pure, so an answer never goes stale; a caller gets an array of its own.
 */
export function remembered<T>(split: (text: string) => T[]): (text: string) => T[] {
  const known = new Map<string, T[]>();
  let size = 0;
  return (text) => {
    let parts = known.get(text);
    if (!parts) {
      parts = split(text);
      size += text.length;
      if (size > MAX_REMEMBERED) {
        known.clear();
        size = text.length;
      }
      known.set(text, parts);
    }
    return [...parts];
  };
}
