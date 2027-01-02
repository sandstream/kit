/**
 * A home folder of its own for one test. kit looks for its wrapper in the user's home
 * (`~/.kit/bin/kit`) and writes it there, so a test that leaves HOME alone can change the answer of
 * another test file running beside it, and a developer's own wrapper.
 */
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";

const KEYS = ["HOME", "USERPROFILE"] as const;

/** Point this process's home at a new empty folder, or at `home`. Returns the way back. */
export function useTempHome(home?: string): () => void {
  const dir = home ?? mkdtempSync(join(tmpdir(), "kit-test-home-"));
  mkdirSync(dir, { recursive: true });
  const saved = KEYS.map((key) => [key, process.env[key]] as const);
  for (const key of KEYS) process.env[key] = dir;
  return () => {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    if (home === undefined) rmTemp(dir);
  };
}
