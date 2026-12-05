/**
 * `.kit.toml [policy].untriaged_scripts = "deny"`: the gate refuses what it otherwise only names.
 *
 * kit-research `binance-2026-10-29-incident-vs-kit` records the owner's decision: the gate names a
 * remote script it did not triage and a bare install that runs lifecycle scripts (kit#906,
 * `install-gate-notes.ts`), and blocking them is an opt-in under `[policy]`. Off (`"notice"`, the
 * default), nothing changes. On, the notes of that class become a refusal, and a command in that
 * class the gate cannot read is refused too (fail closed):
 * - a download piped into a command named by a variable or a substitution (`curl … | $SHELL`);
 * - a command too long for the notes to read that mentions a download or an install.
 *
 * The setting is read from the project's `.kit.toml`. A `.kit.toml` that sets the key and does not
 * load counts as on, so a typo in the value cannot turn the refusal off.
 * Read without execution.
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { shellPipelines, shellWords, shellWordValue } from "./install-gate-words.js";

export type UntriagedScriptsMode = "notice" | "deny";

/** The longest command `install-gate-notes.ts` reads. */
const MAX_READ = 100_000;
const DOWNLOAD = new Set(["curl", "wget"]);
const KEY_SET = /^\s*untriaged_scripts\s*=/m;

/**
 * The mode `.kit.toml` in `dir` sets: `"notice"` without a file or the key. The full config loads
 * only when the text sets the key, so every other gate call reads one file and nothing more.
 */
export async function untriagedScriptsMode(dir: string): Promise<UntriagedScriptsMode> {
  const path = join(dir, ".kit.toml");
  const text = await readFile(path, "utf8").catch(() => "");
  if (!KEY_SET.test(text)) return "notice";
  const { loadConfig } = await import("./config.js");
  try {
    return (await loadConfig(path)).policy?.untriaged_scripts ?? "notice";
  } catch {
    return "deny"; // the key is set and the file does not load: fail closed
  }
}

/** A word the gate cannot name a command from: a variable or a substitution. */
function dynamic(word: string | undefined): boolean {
  return word !== undefined && /[$`]/.test(word);
}

/** The first word of a pipeline stage after `VAR=value` assignments, raw. */
function head(stage: string): string | undefined {
  return shellWords(stage).find((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
}

/** Why `command` is in the class but cannot be read, or null. Pure. */
export function unreadableUntriaged(command: string): string | null {
  if (command.length > MAX_READ) {
    return /\b(?:curl|wget|install|ci)\b/.test(command)
      ? `a command over ${MAX_READ} characters that downloads or installs`
      : null;
  }
  for (const stages of shellPipelines(command)) {
    let downloaded = false;
    for (const stage of stages) {
      const word = head(stage);
      if (downloaded && dynamic(word)) return `a download piped into ${word}`;
      // Any word, so `sudo curl …` and `env X=1 wget …` count: reading more only refuses more.
      downloaded ||= shellWords(stage).some((w) =>
        DOWNLOAD.has(shellWordValue(w).replace(/^.*\//, "")),
      );
    }
  }
  return null;
}

/** The notes of `install-gate-notes.ts` that this setting refuses. */
function untriagedNotes(notes: readonly string[]): string[] {
  return notes.filter(
    (n) => n.startsWith("remote script, not triaged") || n.startsWith("bare install"),
  );
}

/**
 * The refusal for `command` under `"deny"`, or null. `notes` are the command's install notes.
 * The reason names the setting, what the command runs, and the safe alternative.
 */
export function untriagedRefusal(command: string, notes: readonly string[]): string | null {
  const found = untriagedNotes(notes);
  const unreadable = found.length === 0 ? unreadableUntriaged(command) : null;
  if (found.length === 0 && !unreadable) return null;
  const what = unreadable ? `cannot read ${unreadable} (fail-closed)` : found.join("; ");
  return (
    `[policy].untriaged_scripts = "deny": ${what}. Triage it first (\`kit triage npm <name>\` for ` +
    "each package it names; download a remote script, read it, then run the file), or run " +
    "the install with `--ignore-scripts`"
  );
}
