/**
 * The words of a search that no message holds.
 *
 * When no message holds every word, `searchMessages` falls back to messages that hold any of them. A
 * question whose telling word is not in the store then lists twenty messages that share only "why" and
 * "not" (kit-research `funes-memory-vs-kit`: "why not a message broker"). Naming the missing word says
 * that the list does not answer, and which word to replace.
 *
 * Deterministic: a word is missing when no hit holds it and a search for it alone finds nothing.
 */
import type { DatabaseSync } from "node:sqlite";
import { searchMessages, type SearchOptions } from "./db.js";
import type { SearchHit } from "./types.js";

/** The words, each once, as they were written. `opts` is the scope the hits came from. */
export function unmatchedWords(
  db: DatabaseSync,
  query: string,
  hits: readonly SearchHit[],
  opts: Omit<SearchOptions, "limit" | "recencyBoost"> = {},
): string[] {
  const words = new Map<string, string>();
  for (const raw of query.split(/\s+/)) {
    const word = raw.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, "");
    // `didn't` and `what's` tell nothing about the subject.
    if (word && !/['’]/.test(word)) words.set(word.toLowerCase(), word);
  }
  // A word in a hit needs no search of its own; the common words are nearly always in one.
  const shown = hits.map((h) => (h.content ?? "").toLowerCase()).join("\n");
  return [...words]
    .filter(([lower]) => !shown.includes(lower))
    .map(([, word]) => word)
    .filter((word) => searchMessages(db, word, { ...opts, limit: 1 }).length === 0);
}
